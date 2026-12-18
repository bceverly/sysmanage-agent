# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""What a diagnostics bundle may read, and how it is cleaned (ROADMAP 28.2).

The bundle used to carry ``config.yaml`` from the working directory and the
tail of ``logs/agent.log`` as they were, so the auto-approve and enrollment
tokens and any secret an older agent had logged went to the server.  The
bundle now reads the agent's real config file and log, and passes both
through ``log_redaction`` (the same rules the log handlers use).
"""

import os
from typing import Any, List

import yaml

from src.i18n import _
from src.sysmanage_agent.utils import log_redaction

# Every section ``collect_diagnostics`` can fill, in its order.
KNOWN_TYPES = (
    "system_logs",
    "configuration_files",
    "network_info",
    "process_info",
    "disk_usage",
    "environment_variables",
    "agent_logs",
    "error_logs",
)


def requested_types(raw: Any, logger) -> List[str]:
    """The known section names in ``raw``, each once, in the order asked.

    The list used to be unbounded and kept duplicates, so one command could
    run every shell-command section any number of times."""
    if not isinstance(raw, (list, tuple)):
        return []
    wanted: List[str] = []
    for name in raw:
        if name in KNOWN_TYPES:
            if name not in wanted:
                wanted.append(name)
        else:
            logger.warning(
                _("Unknown collection type: %s"), log_redaction.one_line(name)
            )
    return wanted


def agent_config_path(agent) -> str:
    """The config file this agent loaded (``config.yaml`` if unknown)."""
    path = getattr(getattr(agent, "config", None), "config_file", None)
    return path if isinstance(path, str) and path else "config.yaml"


def agent_log_path(agent) -> str:
    """The file this agent logs to: the configured file, else the same
    defaults ``SysManageAgent._default_log_file`` uses (without creating
    anything)."""
    config = getattr(agent, "config", None)
    try:
        configured = config.get_log_file() if config is not None else None
    except Exception:  # pylint: disable=broad-exception-caught
        configured = None
    if isinstance(configured, str) and configured:
        return configured
    env_dir = os.environ.get("SYSMANAGE_LOG_DIR")
    if env_dir:
        return os.path.join(env_dir, "agent.log")
    if os.path.exists("/var/log/sysmanage-agent"):
        return "/var/log/sysmanage-agent/agent.log"
    return os.path.join("logs", "agent.log")


def redacted_config(text: str) -> str:
    """The agent config with every secret-named value replaced.  YAML that
    parses to a mapping is cleaned by key; anything else line by line."""
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError:
        data = None
    if isinstance(data, dict):
        return yaml.safe_dump(
            log_redaction.redact(data), sort_keys=False, default_flow_style=False
        )
    return log_redaction.redact_text(text)
