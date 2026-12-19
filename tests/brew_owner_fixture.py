# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""A root agent whose Homebrew has a given owner, for the brew tests."""

from unittest.mock import patch

from contextlib import contextmanager
from types import SimpleNamespace

from src.sysmanage_agent.collection import brew_as_owner


@contextmanager
def root_brew_owned_by(name):
    """A root agent whose Homebrew is owned by ``name`` (POSIX only)."""
    with patch.object(
        brew_as_owner.os, "geteuid", return_value=0, create=True
    ), patch.object(
        brew_as_owner.os, "stat", return_value=SimpleNamespace(st_uid=501)
    ), patch.object(
        brew_as_owner.pwd, "getpwuid", return_value=SimpleNamespace(pw_name=name)
    ):
        yield
