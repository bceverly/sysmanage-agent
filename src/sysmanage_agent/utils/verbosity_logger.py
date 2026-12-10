# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""
Flexible logging utility for SysManage Agent.

Provides granular logging control with pipe-separated level configuration.
Supports custom formats and selective level filtering.
"""

import logging
from typing import Set

# Module-level constants for repeated strings
_DEFAULT_LOG_FORMAT = "%(levelname)s: %(message)s"
_STANDARD_LEVELS = (
    logging.DEBUG,
    logging.INFO,
    logging.WARNING,
    logging.ERROR,
    logging.CRITICAL,
)


class FlexibleLogger:
    """
    Logger that supports granular level filtering with pipe-separated configuration.

    Examples:
    - "INFO" - INFO and everything more severe (one level is a threshold, as
      in the yaml comment and the standard library: a bare "INFO" used to mean
      INFO alone, which silently dropped every warning and error on the
      installers whose example config says ``level: INFO``)
    - "DEBUG" - everything
    - "INFO|ERROR" - Only info and error messages
    - "WARNING|ERROR|CRITICAL" - Only warnings, errors, and critical messages
    - "INFO|WARNING|ERROR|CRITICAL" - Standard operational logging
    """

    def __init__(self, name: str, config_manager=None):
        """Initialize flexible logger."""
        self.logger = logging.getLogger(name)
        self.name = name
        self.config_manager = config_manager

        # Parse enabled levels from config
        self.enabled_levels = self._parse_enabled_levels()

        # Don't add handlers here - main.py sets up the file handler
        # We only control the logger level, not the handler destination
        self.logger.setLevel(logging.DEBUG)  # Let our filtering logic control output

    def _parse_enabled_levels(self) -> Set[int]:
        """Parse pipe-separated levels from config into a set of logging constants."""
        try:
            level_config = (
                self.config_manager.get("logging.level", "INFO|WARNING|ERROR|CRITICAL")
                if self.config_manager
                else "INFO|WARNING|ERROR|CRITICAL"
            )
            if "|" not in level_config:
                threshold = getattr(logging, level_config.strip().upper(), None)
                if isinstance(threshold, int):
                    return {lvl for lvl in _STANDARD_LEVELS if lvl >= threshold}

            enabled_levels = set()
            # Split by pipe and parse each level
            for level_name in level_config.split("|"):
                level_name = level_name.strip().upper()
                if hasattr(logging, level_name):
                    enabled_levels.add(getattr(logging, level_name))

            return enabled_levels
        except Exception:  # pylint: disable=broad-exception-caught
            # Default fallback to standard operational logging
            return {logging.INFO, logging.WARNING, logging.ERROR, logging.CRITICAL}

    def _get_log_format(self) -> str:
        """Get log format from config."""
        try:
            return (
                self.config_manager.get("logging.format", _DEFAULT_LOG_FORMAT)
                if self.config_manager
                else _DEFAULT_LOG_FORMAT
            )
        except Exception:  # pylint: disable=broad-exception-caught
            return _DEFAULT_LOG_FORMAT

    def _should_log(self, level: int) -> bool:
        """Check if message should be logged based on configured levels."""
        return level in self.enabled_levels

    def debug(self, msg: str, *args, **kwargs):
        """Log debug message if verbosity allows."""
        if self._should_log(logging.DEBUG):
            self.logger.debug(msg, *args, **kwargs)

    def info(self, msg: str, *args, **kwargs):
        """Log info message if verbosity allows."""
        if self._should_log(logging.INFO):
            self.logger.info(msg, *args, **kwargs)

    def warning(self, msg: str, *args, **kwargs):
        """Log warning message if verbosity allows."""
        if self._should_log(logging.WARNING):
            self.logger.warning(msg, *args, **kwargs)

    def error(self, msg: str, *args, **kwargs):
        """Log error message if verbosity allows."""
        if self._should_log(logging.ERROR):
            self.logger.error(msg, *args, **kwargs)

    def exception(self, msg: str, *args, **kwargs):
        """Log an error message with exception traceback if verbosity allows.

        Mirrors ``logging.Logger.exception``: emitted at ERROR level with the
        active traceback attached.  Provided so call sites can use
        ``logger.exception(...)`` uniformly whether the underlying logger is a
        stdlib ``Logger`` or this wrapper.
        """
        if self._should_log(logging.ERROR):
            self.logger.exception(msg, *args, **kwargs)

    def critical(self, msg: str, *args, **kwargs):
        """Log critical message if verbosity allows."""
        if self._should_log(logging.CRITICAL):
            self.logger.critical(msg, *args, **kwargs)


def get_logger(name: str, config_manager=None) -> FlexibleLogger:
    """Get a flexible logger instance with granular level control."""
    return FlexibleLogger(name, config_manager)
