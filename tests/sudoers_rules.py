# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Does a package's sudoers file allow this exact argv?

tests/test_sudoers_allowlist.py holds the PROGRAMS each file grants to the
allowlist; this answers the finer question a call site needs -- whether the
ARGUMENTS it passes match a rule.  A rule ``pkg update`` does not match
``pkg update -q``, and sudo then asks for a password nobody will type.

sudo's own semantics: a rule with no arguments allows any; ``""`` allows
none; otherwise the argument string is matched as a whole, ``*`` matching
anything (white space included); BSD sudo's ``^...$`` is a regular
expression.  A bare program name in the argv matches a rule for any path
ending in that name (sudo resolves it through secure_path).
"""

import fnmatch
import re
from typing import Sequence

from tests.test_sudoers_allowlist import _command_specs


def _arguments_match(pattern: str, arguments: str) -> bool:
    if pattern == '""':
        return arguments == ""
    if pattern.startswith("^") and pattern.endswith("$"):
        return re.fullmatch(pattern[1:-1], arguments) is not None
    return fnmatch.fnmatchcase(arguments, pattern.replace("\\,", ","))


def allows(family: str, argv: Sequence[str]) -> bool:
    """True when some rule in ``family``'s sudoers file permits ``argv``."""
    program, arguments = str(argv[0]), " ".join(str(a) for a in argv[1:])
    for spec in _command_specs(family):
        path, _sep, pattern = spec.partition(" ")
        if path != program and not path.endswith("/" + program):
            continue
        if not pattern.strip() or _arguments_match(pattern.strip(), arguments):
            return True
    return False
