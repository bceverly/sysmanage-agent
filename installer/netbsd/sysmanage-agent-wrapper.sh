#!/bin/sh
# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

# Wrapper script for sysmanage-agent to set Python path

# rc starts the agent with the base PATH (/sbin:/bin:/usr/sbin:/usr/bin),
# which has none of pkgsrc's programs -- sudo among them -- so every
# privileged step failed with "No such file or directory: 'sudo'" (backup
# configure and ClamAV deployment, production, 2026-11-30).  Base first, so
# pkgsrc never shadows a base tool; /usr/local/sbin is where restate's
# package installs.
export PATH="${PATH:-/sbin:/bin:/usr/sbin:/usr/bin}:/usr/pkg/sbin:/usr/pkg/bin:/usr/local/sbin:/usr/local/bin"
export PYTHONPATH="/usr/pkg/lib/sysmanage-agent/src:${PYTHONPATH}"
# The package's own Python (OpenSSL 3.5, every dependency inside it), not
# pkgsrc's, which links OpenSSL 3.0 and cannot negotiate post-quantum key
# exchange (ROADMAP 28.18).
exec /usr/pkg/lib/sysmanage-agent/python/bin/python3.12 /usr/pkg/lib/sysmanage-agent/main.py "$@"
