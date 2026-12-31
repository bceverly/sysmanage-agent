#!/bin/sh
# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.
#
# Smoke test of the cross-built packages (package-cross.sh) on their own
# release and processor, as root in a disposable machine of the leg (CI's
# emulated VM, or a lab VM): what the cross builds cannot run on Linux.
# Also the Linux processors cross-built with installer/cross/
# linux-toolchain.sh (riscv64, ppc64le, s390x; ROADMAP 28.37), in an
# emulated container of the release the package is for.
#
#   sh installer/cross/smoke-packages.sh [--tests NGINX-TESTS.tar.gz] PACKAGE...
#
# Each PACKAGE is installed with the OS's own tool (pkg add, pkg_add; on
# Linux dpkg -i, rpm -i --nodeps, apk add: a container has no systemd for
# the rpm's dependency, and nothing the package starts needs it), then:
#
#   sysmanage-nginx       every nginx configure run test answered for the
#                         cross build (--tests, build-nginx-cross.sh) gives
#                         the answer recorded, on this system; nginx -V
#                         reports OpenSSL 3.5; nginx -t passes; a live nginx
#                         serves a page over TLS 1.3 and negotiates
#                         X25519MLKEM768 with a post-quantum client and X25519
#                         with a classical one (the cross-built openssl from
#                         the tests archive is the client)
#   sysmanage-postgresql  initdb, start, a connection that runs a query,
#                         over the socket and over TLS, and a stop
#   sysmanage-sudo        sudo -V, visudo -c, a sudoers.d rule that sudo -l
#                         lists for its user
#
# Exits non-zero on the first failure.  Same file in sysmanage and
# sysmanage-agent.

set -eu

PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin:/usr/pkg/sbin:/usr/pkg/bin
export PATH
TESTS=""
if [ "${1:-}" = --tests ]; then
	TESTS=$(cd "$(dirname "$2")" && pwd)/$(basename "$2")
	shift 2
fi
[ $# -gt 0 ] || { sed -n '13,30p' "$0" >&2; exit 2; }
OS=$(uname -s)
WORK=$(mktemp -d /tmp/smoke-packages.XXXXXX)
fail() { echo "smoke-packages.sh: FAIL: $*" >&2; exit 1; }
say() { printf '\n==> %s\n' "$*"; }
echo "Smoke test on $(uname -srm) ($(uname -p))"

install_pkg() {
	case "$OS" in
		FreeBSD) env ASSUME_ALWAYS_YES=yes pkg add "$1" ;;
		NetBSD) pkg_add "$1" ;;
		Linux)
			case "$1" in
				*.deb) dpkg -i "$1" ;;
				*.rpm) rpm -i --nodeps "$1" ;;
				*.apk) apk add --allow-untrusted --no-network "$1" ;;
				*) false ;;
			esac ;;
	esac || fail "$1 did not install"
}

prefix() {
	case "$OS" in
		FreeBSD) echo /usr/local ;;
		Linux) echo /usr ;;
		*) echo /usr/pkg ;;
	esac
}

# Every configure run test, run here, must give the answer the cross build
# recorded (build-nginx-cross.sh's NGX_CROSS_TESTS: "t<n> <status> <name>").
nginx_answers() {
	mkdir -p "$WORK/tests"
	tar -xzf "$TESTS" -C "$WORK"
	while IFS="$(printf '\t')" read -r prog want feature; do
		if "$WORK/tests/$prog" >/dev/null 2>&1; then got=0; else got=1; fi
		[ "$got" = "$want" ] || fail "configure test \"$feature\": answered $want, this system says $got"
		echo "  $feature: $want, as answered"
	done < "$WORK/tests/INDEX"
}

nginx_smoke() {
	nginx=$(prefix)/lib/sysmanage-nginx/sbin/nginx
	[ -x "$nginx" ] || fail "no $nginx"
	[ -z "$TESTS" ] || nginx_answers
	"$nginx" -V 2>&1 | sed 's/^/  /'
	"$nginx" -V 2>&1 | grep -q "built with OpenSSL 3\.5\." || fail "nginx -V does not report OpenSSL 3.5"
	openssl=$WORK/tests/openssl
	[ -x "$openssl" ] || fail "no cross-built openssl client (pass --tests)"
	T=$WORK/live
	mkdir -p "$T/state" "$T/logs"
	printf '[req]\ndistinguished_name = dn\n[dn]\n' > "$T/req.cnf"
	"$openssl" req -config "$T/req.cnf" -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
		-nodes -days 1 -subj /CN=localhost -keyout "$T/key.pem" -out "$T/cert.pem" 2>/dev/null ||
		fail "the openssl client cannot make a certificate"
	cat > "$T/nginx.conf" <<EOF
user root $(id -gn root);
daemon on;
pid $T/state/nginx.pid;
error_log $T/logs/error.log;
events { worker_connections 64; }
http {
    access_log off;
    client_body_temp_path $T/state/body;
    proxy_temp_path $T/state/proxy;
    fastcgi_temp_path $T/state/fastcgi;
    uwsgi_temp_path $T/state/uwsgi;
    scgi_temp_path $T/state/scgi;
    server {
        listen 127.0.0.1:18443 ssl;
        http2 on;
        ssl_certificate $T/cert.pem;
        ssl_certificate_key $T/key.pem;
        ssl_protocols TLSv1.2 TLSv1.3;
        location / { return 200 "group=\$ssl_curve\n"; }
    }
}
EOF
	"$nginx" -t -c "$T/nginx.conf" -p "$T" || fail "nginx -t"
	"$nginx" -c "$T/nginx.conf" -p "$T" || fail "nginx did not start"
	sleep 2
	pq=$(nginx_ask X25519MLKEM768)
	classical=$(nginx_ask X25519)
	"$nginx" -c "$T/nginx.conf" -p "$T" -s stop || true
	echo "  post-quantum client: $pq; classical client: $classical"
	[ "$pq" = X25519MLKEM768 ] || fail "post-quantum client got '$pq'"
	[ "$classical" = X25519 ] || fail "classical client got '$classical'"
}

nginx_ask() {
	printf 'GET / HTTP/1.0\r\nHost: localhost\r\n\r\n' |
		"$WORK/tests/openssl" s_client -quiet -connect 127.0.0.1:18443 -groups "$1" 2>/dev/null |
		sed -n 's/^group=//p'
}

postgresql_smoke() {
	p=$(prefix)
	"$p/bin/postgres" --version || fail "postgres --version"
	if [ "$OS" = FreeBSD ]; then
		account=postgres
		data=/var/db/postgres/data-smoke
		sysrc postgresql_enable=YES postgresql_data="$data" >/dev/null
		service postgresql initdb || fail "service postgresql initdb"
	else
		account=pgsql
		data=/usr/pkg/pgsql/data-smoke
		cp "$p/share/examples/rc.d/pgsql" /etc/rc.d/pgsql
		# NetBSD's default System V semaphore limits are too small for
		# initdb (the server package's install message says so).
		sysctl -w kern.ipc.semmni=128 kern.ipc.semmns=2048 kern.ipc.semmnu=256 >/dev/null
		printf 'pgsql=YES\npgsql_data=%s\n' "$data" >> /etc/rc.conf
	fi
	# TLS with a certificate of the server's own.
	pg_ssl "$data" "$account"
	if [ "$OS" = FreeBSD ]; then
		service postgresql start || fail "service postgresql start"
	else
		/etc/rc.d/pgsql start || fail "/etc/rc.d/pgsql start"
	fi
	# HOME: su -m keeps root's, whose ~/.postgresql libpq cannot read.
	out=$(su -m "$account" -c "env HOME=/tmp $p/bin/psql -X -At -d postgres -c 'select version()'") ||
		fail "psql over the socket"
	echo "  $out"
	ssl=$(su -m "$account" -c "env HOME=/tmp $p/bin/psql -X -At 'host=127.0.0.1 dbname=postgres sslmode=require' -c 'select ssl, version from pg_stat_ssl where pid = pg_backend_pid()'") ||
		fail "psql over TLS"
	echo "  TLS: $ssl"
	case "$ssl" in "t|TLSv1.3") ;; *) fail "the TLS connection reports '$ssl'" ;; esac
	if [ "$OS" = FreeBSD ]; then service postgresql stop; else /etc/rc.d/pgsql stop; fi
}

# initdb if the rc script has not, then a self-signed certificate and
# ssl = on; local TCP connections trusted (a smoke test, not a setup).
pg_ssl() {
	if [ ! -f "$1/PG_VERSION" ]; then
		install -d -o "$2" -m 0700 "$1"
		su -m "$2" -c "env LC_ALL=C $(prefix)/bin/initdb -D $1 -U $2 --auth=trust" || fail "initdb"
	fi
	openssl=$WORK/tests/openssl
	[ -x "$openssl" ] || openssl=openssl
	printf '[req]\ndistinguished_name = dn\n[dn]\n' > "$WORK/pg.cnf"
	"$openssl" req -config "$WORK/pg.cnf" -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost \
		-keyout "$1/server.key" -out "$1/server.crt" 2>/dev/null || fail "no certificate for PostgreSQL"
	chown "$2" "$1/server.key" "$1/server.crt"
	chmod 0600 "$1/server.key"
	echo "ssl = on" >> "$1/postgresql.conf"
	echo "host all all 127.0.0.1/32 trust" >> "$1/pg_hba.conf"
}

sudo_smoke() {
	sudo -V | head -1
	sudo -V | grep -q "^Sudo version 1\.9\." || fail "sudo -V"
	visudo -c || fail "visudo -c"
	id smoketest >/dev/null 2>&1 || useradd -m smoketest
	echo "smoketest ALL=(root) NOPASSWD: /usr/bin/id" > /usr/pkg/etc/sudoers.d/smoketest
	chmod 0440 /usr/pkg/etc/sudoers.d/smoketest
	visudo -c || fail "visudo -c with the rule"
	sudo -l -U smoketest | tee "$WORK/sudo-l"
	grep -q "NOPASSWD: /usr/bin/id" "$WORK/sudo-l" || fail "sudo -l does not list the rule"
	out=$(su -m smoketest -c "sudo -n /usr/bin/id -u") || fail "the rule does not run"
	[ "$out" = 0 ] || fail "sudo ran /usr/bin/id as uid $out"
	rm -f /usr/pkg/etc/sudoers.d/smoketest
}

for package in "$@"; do
	say "$(basename "$package")"
	install_pkg "$package"
	case "$(basename "$package")" in
		sysmanage-nginx-* | sysmanage-nginx_*) nginx_smoke ;;
		sysmanage-postgresql*) postgresql_smoke ;;
		sysmanage-sudo-*) sudo_smoke ;;
		*) echo "  (installed; no checks for this package)" ;;
	esac
done
rm -rf "$WORK"
echo "smoke-packages.sh: all passed"
