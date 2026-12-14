# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""
UTC timestamp logging formatter for SysManage Agent.

This module provides a custom logging formatter that prefixes all log entries
with a UTC timezone timestamp in square brackets followed by a space.

Every time on a line is UTC.  The agent's own format used to put
``%(asctime)s`` -- local time, logging's default converter -- inside a
``[... UTC]`` label after this prefix, so a host not on UTC (t480) logged
``[13:00 UTC] [06:00 UTC]`` (ROADMAP 28.16 C1).  ``converter`` is now
``time.gmtime``, so an ``%(asctime)s`` a configured format still carries is
UTC too.
"""

import datetime
import logging
import time


class UTCTimestampFormatter(logging.Formatter):
    """
    Custom logging formatter that adds UTC timestamps in square brackets.

    Format: [YYYY-MM-DD HH:MM:SS.sss UTC] LEVEL: message
    """

    converter = time.gmtime

    def format(self, record):
        # The record's own time (when it was logged), in UTC.
        created = datetime.datetime.fromtimestamp(record.created, datetime.timezone.utc)
        timestamp = created.strftime("%Y-%m-%d %H:%M:%S.%f")[
            :-3
        ]  # Include milliseconds

        # Format the original message
        original_message = super().format(record)

        # Prefix with UTC timestamp in square brackets
        return f"[{timestamp} UTC] {original_message}"
