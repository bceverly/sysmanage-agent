# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Strategies and the side-effect guard shared by the fuzz tests."""

import asyncio
import builtins
import contextlib
import logging
import os
import shutil
import socket
import subprocess  # nosec B404  # patched out, never run
from typing import List
from unittest.mock import patch

from hypothesis import strategies as st

# --------------------------------------------------------------- strategies

# Strings a hostile server would try: options, paths, URLs, control and
# invisible characters, very long values.
NASTY_STRINGS = [
    "",
    " ",
    "\x00",
    "\n",
    "\r\n",
    "a\nb",
    "pkg\n",
    "-",
    "--",
    "--help",
    "-o APT::Get::AllowUnauthenticated=true",
    ".",
    "..",
    "../../etc/passwd",
    "/",
    "//etc/shadow",
    "/etc/shadow",
    "/tmp/x.deb",
    "x.rpm",
    "https://evil/x.rpm",
    "file:/tmp/x",
    "http://[x",
    "ppa:owner/name",
    "deb [trusted=yes] http://h/ ./",
    "$(id)",
    "`id`",
    "a;id",
    "a|id",
    "C:\\Windows\\System32",
    "\\\\server\\share",
    "\u202eevil",
    "\u2028",
    "\x85",
    "\ud800",
    "\U0001f600",
    "a" * 5000,
]

text = st.one_of(
    st.sampled_from(NASTY_STRINGS),
    st.text(max_size=40),
    st.text(alphabet=st.characters(codec="ascii"), max_size=40),
)
scalars = st.one_of(
    st.none(),
    st.booleans(),
    st.integers(),
    st.integers(min_value=-(2**70), max_value=2**70),
    st.floats(allow_nan=True, allow_infinity=True),
    text,
)
json_values = st.recursive(
    scalars,
    lambda children: st.one_of(
        st.lists(children, max_size=5),
        st.dictionaries(text, children, max_size=5),
    ),
    max_leaves=20,
)
json_objects = st.dictionaries(text, json_values, max_size=6)


def objects_with(keys, values=json_values):
    """Objects that usually carry ``keys`` (each with ``values``), plus junk."""
    fields = {key: values for key in keys}
    return st.builds(
        lambda base, extra: {**extra, **base},
        st.fixed_dictionaries({}, optional=fields),
        json_objects,
    )


# ------------------------------------------------------------------- guard


class SideEffects:
    """Records every attempt to run a program, write or delete a file, or
    open a network connection while it is active; each attempt fails with
    OSError, so the code under test sees an error, never the real thing."""

    def __init__(self):
        self.calls: List[str] = []
        self._stack = contextlib.ExitStack()

    def _blocked(self, what):
        def blocked(*args, **_kwargs):
            self.calls.append(f"{what}{args[:2]!r}")
            raise OSError(f"blocked by the fuzz guard: {what}")

        return blocked

    def _blocked_async(self, what):
        blocked = self._blocked(what)

        async def blocked_async(*args, **kwargs):
            return blocked(*args, **kwargs)

        return blocked_async

    def _open(self, real):
        def guarded(file, *args, **kwargs):
            mode = args[0] if args else kwargs.get("mode", "r")
            if any(flag in str(mode) for flag in "wax+"):
                return self._blocked("open")(file, mode)
            return real(file, *args, **kwargs)

        return guarded

    def _os_open(self, real):
        writing = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND

        def guarded(path, flags, *args, **kwargs):
            if flags & writing:
                return self._blocked("os.open")(path, flags)
            return real(path, flags, *args, **kwargs)

        return guarded

    def __enter__(self):
        enter = self._stack.enter_context
        for name in ("run", "Popen", "call", "check_call", "check_output"):
            enter(patch.object(subprocess, name, self._blocked(f"subprocess.{name}")))
        for name in ("create_subprocess_exec", "create_subprocess_shell"):
            enter(patch.object(asyncio, name, self._blocked_async(f"asyncio.{name}")))
        for name in ("system", "popen", "remove", "unlink", "rename", "replace",
                     "rmdir", "makedirs", "mkdir", "chmod", "chown", "symlink",
                     "link", "truncate"):  # fmt: skip
            if hasattr(os, name):
                enter(patch.object(os, name, self._blocked(f"os.{name}")))
        for name in ("copy", "copy2", "copyfile", "move", "rmtree"):
            enter(patch.object(shutil, name, self._blocked(f"shutil.{name}")))
        enter(patch.object(builtins, "open", self._open(builtins.open)))
        enter(patch.object(os, "open", self._os_open(os.open)))
        enter(patch.object(socket.socket, "connect", self._blocked("connect")))
        enter(patch.object(socket, "create_connection", self._blocked("connect")))
        return self

    def __exit__(self, *exc):
        self._stack.close()
        return False


class LogCapture(logging.Handler):
    """Every record logged while it is attached to the root logger."""

    def __init__(self):
        super().__init__(level=logging.DEBUG)
        self.records: List[logging.LogRecord] = []
        self._level = logging.WARNING

    def emit(self, record):
        self.records.append(record)

    def warned(self) -> bool:
        """Whether anything was logged at WARNING or above."""
        return any(record.levelno >= logging.WARNING for record in self.records)

    def __enter__(self):
        root = logging.getLogger()
        self._level = root.level
        root.addHandler(self)
        root.setLevel(logging.DEBUG)
        return self

    def __exit__(self, *exc):
        root = logging.getLogger()
        root.removeHandler(self)
        root.setLevel(self._level)
        return False


def run(coroutine):
    """Run ``coroutine`` to completion on a fresh event loop."""
    return asyncio.run(coroutine)
