#!/bin/sh
# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

# Wrapper script for sysmanage-agent to set Python path

export PYTHONPATH="/usr/local/lib/sysmanage-agent/src:${PYTHONPATH}"
# The package's own Python (OpenSSL 3.5, every dependency inside it), not
# FreeBSD's, which links base OpenSSL 3.0 and cannot negotiate post-quantum
# key exchange (ROADMAP 28.18).
exec /usr/local/lib/sysmanage-agent/python/bin/python3.12 /usr/local/lib/sysmanage-agent/main.py "$@"