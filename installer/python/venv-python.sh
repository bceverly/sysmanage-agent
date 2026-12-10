#!/bin/sh
# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.
#
# venv-python.sh APP_DIR SYSTEM_PYTHON
#
# Run from the unpacked source at package build time (the RPM specs; the
# .deb's debian/rules makes the same choice itself).  Prints the interpreter
# the agent's venv is to be built with, and records the choice in
# APP_DIR/python-choice:
#
#   system  SYSTEM_PYTHON, when it is 3.11+ and links OpenSSL 3.5+ (or
#           LibreSSL 4.3+): post-quantum key exchange from the OS's own Python
#   bundle  the pinned python-build-standalone build (OpenSSL 3.5), unpacked
#           into APP_DIR/python -- from vendor/python when the source carries
#           it (Copr and OBS build with no network), else downloaded; either
#           way its sha256 is checked
#
# The choice, in order: $SYSMANAGE_AGENT_PYTHON (a package built for many
# releases at once always bundles), vendor/python/choice, else
# SYSTEM_PYTHON itself is asked -- a Copr or OBS build runs in the target
# release.  ROADMAP 28.18.
set -eu

APP_DIR="$1"
SYSTEM_PYTHON="$2"
HELPER="$(dirname "$0")/pinned_python.py"

choice="${SYSMANAGE_AGENT_PYTHON:-}"
if [ -z "$choice" ] && [ -f vendor/python/choice ]; then
    choice="$(cat vendor/python/choice)"
fi
if [ -z "$choice" ]; then
    choice="$("$SYSTEM_PYTHON" "$HELPER" decide --python "$(command -v "$SYSTEM_PYTHON")")"
fi

mkdir -p "$APP_DIR"
case "$choice" in
    bundle)
        if ls vendor/python/cpython-* >/dev/null 2>&1; then
            python="$("$SYSTEM_PYTHON" "$HELPER" fetch --dest "$APP_DIR" --from vendor/python)"
        else
            python="$("$SYSTEM_PYTHON" "$HELPER" fetch --dest "$APP_DIR")"
        fi
        ;;
    system)
        python="$(command -v "$SYSTEM_PYTHON")"
        ;;
    *)
        echo "venv-python.sh: no Python decision ('$choice')" >&2
        exit 1
        ;;
esac
echo "$choice" > "$APP_DIR/python-choice"
echo "Agent Python: $choice ($python)" >&2
printf '%s\n' "$python"
