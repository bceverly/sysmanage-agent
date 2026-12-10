#!/bin/sh
# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

# Wrapper script for sysmanage-agent to set Python path

export PYTHONPATH="/usr/local/lib/sysmanage-agent/src:${PYTHONPATH}"
# The package's own Python where it carries one (FreeBSD 14: the system's
# links base OpenSSL 3.0, which cannot negotiate post-quantum key exchange);
# otherwise the release's own python3.12, which the package depends on only
# where it links OpenSSL 3.5 (ROADMAP 28.18).
PYTHON=/usr/local/lib/sysmanage-agent/python/bin/python3.12
[ -x "$PYTHON" ] || PYTHON=/usr/local/bin/python3.12
exec "$PYTHON" /usr/local/lib/sysmanage-agent/main.py "$@"