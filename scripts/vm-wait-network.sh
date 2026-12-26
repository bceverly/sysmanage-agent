#!/bin/sh
# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.
#
# Run inside a freshly booted CI BSD VM (cross-platform-actions), as the
# step right after "Start ... VM".  It makes the VM's package site and PyPI
# reachable WITHOUT relying on the VM's resolver path, then (FreeBSD)
# refreshes the pkg catalogue.
#
# Why not just wait for DNS: the VM's DNS goes through QEMU's user-mode NAT
# and the runner's Harden-Runner DNS interception.  Lookups that ask one
# question at a time work (getent), but getaddrinfo -- what pkg, pip and nc
# use -- asks for A and AAAA at once from one socket, and one reply is lost
# in the NAT: "Transient resolver failure" for the VM's whole life
# (FreeBSD 14.5, 3.16.1.34-.39, 2026-12-23/24), whatever resolver is set.
# So each name the job needs is resolved here by a method that works (one
# question at a time, or DNS over TCP), checked by a TCP connection to the
# address itself, and pinned in /etc/hosts.  FreeBSD also falls back from
# pkg.freebsd.org to the next mirror in its own SRV list that answers;
# packages stay verified by the repository's signing keys either way.
#
#   sh scripts/vm-wait-network.sh
set -u

OS="$(uname -s)"
case "$OS" in
    FreeBSD) site=pkg.freebsd.org ;;
    OpenBSD) site=cdn.openbsd.org ;;
    NetBSD) site=cdn.NetBSD.org ;;
    *) echo "vm-wait-network: $OS needs no wait"; exit 0 ;;
esac
PYPI_HOSTS="pypi.org files.pythonhosted.org"
# Other hosts the BSD jobs download from (sources, release assets, npm,
# the Rust crates of the sdists pip builds, the ports tree).  Pinned on
# FreeBSD too, best effort.
SOURCE_HOSTS="registry.npmjs.org index.crates.io static.crates.io github.com codeload.github.com objects.githubusercontent.com release-assets.githubusercontent.com nginx.org git.FreeBSD.org www.python.org www.sqlite.org sqlite.org"
pkg_log="${TMPDIR:-/tmp}/vm-wait-network-pkg.log"

say() { echo "vm-wait-network: $*"; }

is_ipv4() {
    printf '%s\n' "$1" | grep -Eq '^[0-9]{1,3}(\.[0-9]{1,3}){3}$'
}

# Every IPv4 address for a name, one per line, by every method this VM has:
# one-question lookups first, then DNS over TCP to public resolvers.
ipv4_of() {
    name="$1"
    {
        if command -v getent >/dev/null 2>&1; then
            getent hosts "$name" 2>/dev/null | awk '{print $1}'
        fi
        for ns in 1.1.1.1 8.8.8.8; do
            if command -v drill >/dev/null 2>&1; then
                drill -t "$name" A "@$ns" 2>/dev/null |
                    awk '$3 == "IN" && $4 == "A" {print $5}'
            elif command -v dig >/dev/null 2>&1; then
                dig +tcp +short "$name" A "@$ns" 2>/dev/null
            elif command -v host >/dev/null 2>&1; then
                host -T -t A "$name" "$ns" 2>/dev/null | awk '/has address/ {print $NF}'
            fi
        done
    } | while read -r addr; do
        if is_ipv4 "$addr"; then echo "$addr"; fi
    done | awk '!seen[$0]++'
}

# A TCP connection to an address (no name involved), on any of the ports.
answers() {
    addr="$1"
    shift
    command -v nc >/dev/null 2>&1 || return 0  # nothing to check with
    for port in "$@"; do
        nc -z -w 5 "$addr" "$port" >/dev/null 2>&1 && return 0
    done
    return 1
}

# Pin NAME to its first IPv4 address that answers on PORTS.  Prints it.
pin() {
    name="$1"
    shift
    for addr in $(ipv4_of "$name"); do
        if answers "$addr" "$@"; then
            if ! grep -Eq "[[:space:]]$name([[:space:]]|\$)" /etc/hosts; then
                printf '%s\t%s\n' "$addr" "$name" | sudo tee -a /etc/hosts >/dev/null
            fi
            echo "$addr"
            return 0
        fi
    done
    return 1
}

# FreeBSD's mirrors as its SRV record lists them (what pkg itself would use
# with working DNS), pkg.freebsd.org first.
freebsd_mirrors() {
    echo pkg.freebsd.org
    for ns in 1.1.1.1 8.8.8.8; do
        command -v drill >/dev/null 2>&1 || break
        drill -t _http._tcp.pkg.freebsd.org SRV "@$ns" 2>/dev/null |
            awk '$4 == "SRV" {sub(/\.$/, "", $8); print $8}'
    done | awk '!seen[$0]++'
}

# Point pkg at MIRROR, no SRV lookup, the kmods repo off (the tests need no
# kernel modules).  pkg.freebsd.org keeps https; another mirror is used
# over http, as pkg did by default for years -- the catalogue and every
# package are still checked against the FreeBSD signing fingerprints.
#
# The override must use the repository names /etc/pkg/FreeBSD.conf uses:
# "FreeBSD" and "FreeBSD-kmods" up to 14, "FreeBSD-ports" and
# "FreeBSD-ports-kmods" from 15.  Writing "FreeBSD" on 15 ADDED a second
# ports repository instead of replacing the first; with two versions of
# pkg on offer, `pkg install` looped on "New version of pkg detected"
# until the VM ran out of swap (freebsd15, 3.16.1.47/.48, 2026-12-25).
# The branch (quarterly or latest) is kept from the default too.
freebsd_repo() {
    mirror="$1"
    scheme=https
    [ "$mirror" = pkg.freebsd.org ] || scheme=http
    conf=/etc/pkg/FreeBSD.conf
    main=FreeBSD
    grep -Eq '^FreeBSD-ports:' "$conf" 2>/dev/null && main=FreeBSD-ports
    branch=$(awk -v repo="$main:" '$1 == repo {on = 1} on && /url:/ {print; exit}' "$conf" 2>/dev/null |
        sed -nE 's|.*/([a-z_0-9]+)"?,?[[:space:]]*$|\1|p')
    [ -n "$branch" ] || branch=quarterly
    sudo mkdir -p /usr/local/etc/pkg/repos
    printf '%s: {\n  url: "%s://%s/${ABI}/%s",\n  mirror_type: "none"\n}\n%s-kmods: { enabled: no }\n' \
        "$main" "$scheme" "$mirror" "$branch" "$main" | sudo tee /usr/local/etc/pkg/repos/FreeBSD.conf >/dev/null
    say "pkg uses $scheme://$mirror ($main, $branch)"
}

freebsd_ready() {
    for mirror in $(freebsd_mirrors); do
        if [ "$mirror" = pkg.freebsd.org ]; then
            addr="$(pin "$mirror" 443)" || continue
        else
            addr="$(pin "$mirror" 80)" || continue
        fi
        say "$mirror is $addr and answers"
        freebsd_repo "$mirror"
        # The log is the CI user's own file, written as that user.
        # shellcheck disable=SC2024
        if sudo pkg update -f >"$pkg_log" 2>&1; then
            return 0
        fi
        say "pkg update through $mirror failed:"
        tail -5 "$pkg_log"
    done
    return 1
}

# FreeBSD: a resolver on 127.0.0.1 (local-unbound, in the base system) that
# forwards to public resolvers.  Programs then ask over loopback -- no NAT --
# and unbound sends each question on its own, from its own random port,
# which is what the one-at-a-time lookups that do work look like.  This
# covers every name a job fetches (python.org, GitHub's asset hosts,
# crates.io, ...), not just the ones pinned below.
LOCAL_DNS_CONF="${TMPDIR:-/tmp}/vm-wait-network-unbound.conf"
local_resolver() {
    command -v local-unbound >/dev/null 2>&1 || return 1
    cat >"$LOCAL_DNS_CONF" <<'CONF'
server:
    interface: 127.0.0.1
    port: 53
    access-control: 127.0.0.0/8 allow
    do-ip6: no
    username: ""
    chroot: ""
    directory: "/tmp"
    pidfile: "/tmp/vm-wait-network-unbound.pid"
    module-config: "iterator"
    outgoing-num-tcp: 10
    infra-host-ttl: 60
forward-zone:
    name: "."
    forward-addr: 1.1.1.1
    forward-addr: 8.8.8.8
    forward-addr: 9.9.9.9
CONF
    sudo local-unbound -c "$LOCAL_DNS_CONF" 2>/dev/null || true
    sleep 1
    if drill "$site" A @127.0.0.1 2>/dev/null | grep -q "IN[[:space:]]*A[[:space:]]"; then
        printf 'nameserver 127.0.0.1\n' | sudo tee /etc/resolv.conf >/dev/null
        say "local resolver on 127.0.0.1 answers; /etc/resolv.conf points at it"
        return 0
    fi
    say "local resolver did not answer; keeping the current resolvers"
    return 1
}

diagnose() {
    echo "--- vm-wait-network diagnostics ---"
    cat /etc/resolv.conf 2>/dev/null
    if pgrep -f vm-wait-network-unbound >/dev/null 2>&1; then echo "local resolver: running"; else echo "local resolver: not running"; fi
    echo "--- /etc/hosts ---"
    cat /etc/hosts
    for name in "$site" $PYPI_HOSTS; do
        addrs="$(ipv4_of "$name" | tr '\n' ' ')"
        echo "$name -> ${addrs:-no IPv4 address by any method}"
        for addr in $addrs; do
            for port in 443 80; do
                if answers "$addr" "$port"; then s=answers; else s="NO answer"; fi
                echo "  $addr:$port $s"
            done
        done
    done
    if answers 1.1.1.1 443; then echo "1.1.1.1:443 answers"; else echo "1.1.1.1:443 NO answer"; fi
    [ -s "$pkg_log" ] && { echo "--- last pkg update ---"; tail -15 "$pkg_log"; }
    netstat -rn 2>/dev/null | head -8
}

if [ "$OS" = FreeBSD ]; then
    local_resolver || true
fi

attempt=1
while :; do
    ok=yes
    if [ "$OS" = FreeBSD ]; then
        freebsd_ready || ok=no
    else
        # OpenBSD and NetBSD resolve fine today: pinning is a bonus, and the
        # plain by-name check the wait always used still counts.
        pin "$site" 443 80 >/dev/null || answers "$site" 443 80 || ok=no
    fi
    if [ "$ok" = yes ]; then
        for name in $PYPI_HOSTS; do
            pin "$name" 443 >/dev/null || say "could not pin $name (pip may still resolve it)"
        done
        if [ "$OS" = FreeBSD ]; then
            # curl 8.24.0 (FreeBSD 14.5 packages, 2026-12-25) asks for A and
            # AAAA at once like getaddrinfo, so every unpinned name failed
            # with "Could not resolve host".  Pin the usual source hosts, and
            # make curl ask for IPv4 only (one question) for everything else:
            # its own ~/.curlrc and root's, since the build steps use sudo.
            for name in $SOURCE_HOSTS; do
                pin "$name" 443 >/dev/null || say "could not pin $name"
            done
            # IPv4-only was not enough (sqlite.org still failed, 2026-12-25):
            # when it works, curl resolves names over DNS-over-HTTPS to
            # 1.1.1.1 itself (an address, so no lookup is needed to reach
            # it), bypassing the VM's resolver for every name.
            curlrc='ipv4'
            if curl -4 -fsS -o /dev/null --max-time 20 \
                --doh-url https://1.1.1.1/dns-query https://www.sqlite.org/ 2>/dev/null; then
                curlrc="$curlrc
doh-url = https://1.1.1.1/dns-query"
                say "curl resolves names over DNS-over-HTTPS (1.1.1.1)"
            else
                say "DNS-over-HTTPS did not answer; curl keeps the system resolver"
            fi
            printf '%s\n' "$curlrc" >"$HOME/.curlrc"
            printf '%s\n' "$curlrc" | sudo tee /root/.curlrc >/dev/null
            say "curl set to IPv4-only lookups (~/.curlrc, /root/.curlrc)"
        fi
        say "$site ready (attempt $attempt)"
        exit 0
    fi
    if [ "$attempt" -ge 6 ]; then
        diagnose
        echo "::error::The VM could not reach $site (or any FreeBSD mirror) after 6 tries; see the diagnostics above."
        exit 1
    fi
    if [ "$OS" = FreeBSD ] && ! grep -q '^nameserver 127.0.0.1' /etc/resolv.conf; then
        local_resolver || true
    fi
    say "$site not ready yet (attempt $attempt of 6); retrying in $((attempt * 10)) s"
    sleep $((attempt * 10))
    attempt=$((attempt + 1))
done
