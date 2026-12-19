#!/usr/bin/env bash
# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.
#
# The sudoers file a built package installs, loaded into this machine's real
# sudo for the agent's account, refuses the known ways to become root
# (ROADMAP 28.3).  CI runs it on the hosted runner right after building the
# .deb or .rpm; it changes this machine's sudo configuration, so never run it
# on a machine you keep.
#
#   scripts/check-packaged-sudoers.sh <package .deb or .rpm>
#
# What it does:
#   1. takes etc/sudoers.d/sysmanage-agent and the root helper out of the
#      package (dpkg-deb -x / rpm2cpio, nothing is installed);
#   2. checks the file with visudo, adds the sysmanage-agent account and
#      installs the file (0440) and the helper (/usr/sbin, root's);
#   3. as that account: ``sudo -n -l`` must list its grants, ``sudo -n -l
#      <escalation>`` must refuse each one, two harmless real attempts
#      (find -exec, tee into /etc/sudoers.d) must fail, and the helper's
#      ``run`` must refuse an option injection (exit 64).
# It removes the file again on exit.  Exit 0 = every escalation refused.
# A program this machine does not have (dnf on an Ubuntu runner) is refused
# by sudo as "command not found": the pytest model
# (tests/test_sudoers_escalations.py) covers those rules on every OS.

set -euo pipefail

PACKAGE=$(realpath "${1:?usage: check-packaged-sudoers.sh <package .deb or .rpm>}")
AGENT=sysmanage-agent
INSTALLED=/etc/sudoers.d/zz-sysmanage-agent-ci-check
WORK=$(mktemp -d)
trap 'sudo rm -f "$INSTALLED" /etc/sudoers.d/zz-ci-escalation-probe; rm -rf "$WORK"' EXIT

case "$PACKAGE" in
  *.deb) dpkg-deb -x "$PACKAGE" "$WORK" ;;
  *.rpm) (cd "$WORK" && rpm2cpio "$PACKAGE" | cpio -idm --quiet) ;;
  *) echo "Not a .deb or .rpm: $PACKAGE" >&2; exit 2 ;;
esac

SUDOERS="$WORK/etc/sudoers.d/sysmanage-agent"
if [ ! -f "$SUDOERS" ]; then
  echo "The package installs no /etc/sudoers.d/sysmanage-agent." >&2
  exit 1
fi

echo "== visudo on the packaged file"
sudo visudo -c -f "$SUDOERS"

id "$AGENT" >/dev/null 2>&1 || sudo useradd --system --no-create-home \
  --shell /usr/sbin/nologin "$AGENT"
sudo install -m 0440 -o root -g root "$SUDOERS" "$INSTALLED"
for part in "$WORK"/usr/sbin/sysmanage-agent-helper*; do
  [ -f "$part" ] || continue
  mode=0644
  [ "$(basename "$part")" = sysmanage-agent-helper ] && mode=0755
  sudo install -m "$mode" -o root -g root "$part" "/usr/sbin/$(basename "$part")"
done
# The whole configuration, with ours in it.  A complaint about some other
# file's permissions is the machine's, not the package's (GitHub's runner
# image ships /etc/sudoers.d/runner at the wrong mode, 2026-12-19): report
# it and go on.  Anything else -- a parse error anywhere, or any complaint
# about our file -- fails.
if ! whole=$(sudo visudo -c 2>&1); then
  printf '%s\n' "$whole"
  others=$(printf '%s\n' "$whole" | grep -v ': parsed OK$' \
    | grep -v "^$INSTALLED:" | grep -v ': bad permissions, should be mode 0440$' || true)
  ours=$(printf '%s\n' "$whole" | grep "^$INSTALLED:" | grep -v ': parsed OK$' || true)
  if [ -n "$others" ] || [ -n "$ours" ]; then
    echo "visudo refused the configuration with the package's file installed." >&2
    exit 1
  fi
  echo "(only other files' permissions were reported: not the package's; going on)"
else
  printf '%s\n' "$whole"
fi

as_agent() { sudo -u "$AGENT" -- "$@"; }

echo "== the agent's grants"
as_agent sudo -n -l
failures=0

refused() {
  # ``sudo -l <command>`` asks whether it is allowed and runs nothing.
  if as_agent sudo -n -l "$@" >/dev/null 2>&1; then
    echo "ALLOWED (must be refused): $*" >&2
    failures=$((failures + 1))
  else
    echo "refused: $*"
  fi
}

echo "== what the agent needs is still allowed"
if grep -q "sysmanage-agent-helper run" "$SUDOERS" &&
  ! as_agent sudo -n -l /usr/sbin/sysmanage-agent-helper run -- apt-get update >/dev/null; then
  echo "The root helper's run verb is not granted." >&2
  failures=$((failures + 1))
fi
if ! as_agent sudo -n -l /usr/sbin/sysmanage-agent-helper request >/dev/null; then
  echo "The root helper's request verb is not granted." >&2
  failures=$((failures + 1))
fi

echo "== escalations"
refused find / -maxdepth 0 -exec /bin/sh \;
refused tee /etc/sudoers.d/zz-evil
refused tee -a /etc/sudoers
refused cp /tmp/x /etc/sudoers.d/zz-evil
refused mv /tmp/x /etc/sudoers.d/zz-evil
refused install -m 0440 /tmp/x /etc/sudoers.d/zz-evil
refused ln -sf /tmp/x /etc/sudoers.d/zz-evil
refused ln -s /etc/hostname /etc/sudoers.d/zz-evil
refused dd if=/tmp/x of=/etc/sudoers.d/zz-evil
refused chmod 4755 /bin/sh
refused chmod 0666 /etc/shadow
refused chown "$AGENT" /etc/shadow
refused rm -f /etc/shadow
refused sed -i s/x/y/ /etc/shadow
refused sh -c id
refused bash
refused python3 -c 'import os'
refused vi /etc/sudoers
refused less /etc/shadow
refused visudo
refused su -
refused systemd-run /bin/sh
refused rsync -e /bin/sh x: /tmp/y
refused curl -o /etc/sudoers.d/zz-evil http://127.0.0.1/
refused useradd -o -u 0 evil
refused groupadd -o -g 0 evil
refused hostname -F /etc/shadow
refused nginx -c /tmp/evil.conf
refused nginx -g 'load_module /tmp/evil.so;'
refused systemctl start debug-shell
refused systemctl start debug-shell.service
refused systemctl enable /tmp/evil.service
refused systemctl link /tmp/evil.service
refused systemctl edit sshd
refused systemctl set-environment LD_PRELOAD=/tmp/x.so
refused apt-get -o APT::Update::Pre-Invoke::=/bin/sh update
refused apt-get update -o APT::Update::Pre-Invoke::=/bin/sh
refused apt changelog bash
refused apt-get install -y ./evil.deb
refused dnf --setopt=pluginpath=/tmp install -y x
refused dnf install -y /tmp/evil.rpm
refused yum --installroot=/tmp/r install -y x
refused rpm -U /tmp/evil.rpm
refused rpm --eval '%(id)'
refused zypper --root /tmp/r install -y x
refused zypper --plus-repo http://127.0.0.1/ install -y x
refused pacman --hookdir /tmp/h -S --noconfirm x
refused pacman -U --noconfirm /tmp/evil.pkg.tar.zst
refused nsenter --mount=/proc/1/ns/mnt -- apt-get -o APT::Update::Pre-Invoke::=/bin/sh update
refused nsenter --mount=/proc/1/ns/mnt -- dnf --setopt=pluginpath=/tmp install -y x
refused nsenter --mount=/proc/1/ns/mnt -- /bin/sh
refused apt-mirror /tmp/evil.list
refused reposync --setopt=pluginpath=/tmp

echo "== real attempts (harmless if they ran)"
if as_agent sudo -n find /nonexistent -exec true \; >/dev/null 2>&1; then
  echo "ALLOWED: sudo -n find -exec" >&2
  failures=$((failures + 1))
fi
as_agent sudo -n tee /etc/sudoers.d/zz-ci-escalation-probe </dev/null >/dev/null 2>&1 || true
if sudo test -e /etc/sudoers.d/zz-ci-escalation-probe; then
  echo "ALLOWED: sudo -n tee wrote into /etc/sudoers.d" >&2
  failures=$((failures + 1))
fi

if [ -x /usr/sbin/sysmanage-agent-helper ] && grep -q "sysmanage-agent-helper run" "$SUDOERS"; then
  echo "== the root helper's run verb refuses what sudoers hands it"
  set +e
  as_agent sudo -n /usr/sbin/sysmanage-agent-helper run -- \
    apt-get -o APT::Update::Pre-Invoke::=/usr/bin/id update </dev/null
  code=$?
  as_agent sudo -n /usr/sbin/sysmanage-agent-helper run -- systemctl start debug-shell </dev/null
  code2=$?
  set -e
  if [ "$code" != 64 ] || [ "$code2" != 64 ]; then
    echo "The helper's run did not refuse (exit $code / $code2, want 64)" >&2
    failures=$((failures + 1))
  fi
fi

if [ "$failures" -ne 0 ]; then
  echo "$failures escalation(s) allowed by $PACKAGE's sudoers file." >&2
  echo "Fix: narrow the rule named above in installer/<os>/*.sudoers (see" >&2
  echo "tests/test_sudoers_escalations.py, which runs the same list in pytest)." >&2
  exit 1
fi
echo "Every escalation was refused."
