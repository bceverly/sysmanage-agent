# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""A faithful model of how sudo (and OpenBSD's doas) decide one argv.

ROADMAP 28.3: the tests that prove an escalation is refused must not use a
looser matcher than sudo does, or a rule that lets the account become root
would pass.  So this follows sudo's own ``command_matches`` and
``command_args_match`` (plugins/sudoers/match_command.c):

* the command is matched on its path, ``*`` / ``?`` / ``[...]`` never
  crossing a ``/`` (FNM_PATHNAME); a bare program name in the argv is the
  program sudo finds on its secure_path, so it matches a rule for any path
  ending in that name;
* a rule with no arguments allows ANY arguments; ``""`` allows none;
* arguments starting with ``^`` (and ending ``$``) are a regular expression
  over the whole argument string (BSD sudo; sudo-rs has none);
* otherwise the argument string (the argv words joined by single spaces) is
  matched with fnmatch WITHOUT FNM_PATHNAME: ``*`` matches anything,
  spaces and slashes included, so ``apt-get *`` matches ``apt-get -o
  X=sh update``; a backslash makes the next character literal;
* ``Cmnd_Alias`` names expand; a ``!`` (negated) command is reported, never
  honored (a negated rule is bypassable: copy the program, or use another).

sudo-rs (Ubuntu 26.04) is stricter -- a ``*`` only as a whole trailing word
-- so anything this model refuses, sudo-rs refuses too.

doas (doas.conf(5)): ``cmd`` is an exact path; without ``args`` any
arguments are allowed, with ``args`` exactly those words and no more.
"""

import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

ROOT = Path(__file__).resolve().parent.parent

# Every package's sudoers or doas file, by the OS family it is installed on.
SUDOERS_BY_FAMILY: Dict[str, str] = {
    "debian": "installer/ubuntu/sysmanage-agent.sudoers",
    "rhel": "installer/centos/sysmanage-agent.sudoers",
    "suse": "installer/opensuse/sysmanage-agent.sudoers",
    "arch": "installer/arch/sysmanage-agent.sudoers",
    "alpine": "installer/alpine/sysmanage-agent.sudoers",
    "freebsd": "installer/freebsd/sysmanage-agent.sudoers",
    "netbsd": "installer/netbsd/sysmanage_agent.sudoers",
}
DOAS_FILE = "installer/openbsd/files/sysmanage_agent.doas"
LINUX_FAMILIES = ("debian", "rhel", "suse", "arch", "alpine")


@dataclass(frozen=True)
class Rule:
    """One command a file grants: ``path`` (may hold wildcards), ``args``
    (None: any arguments), and whether it was negated."""

    path: str
    args: Optional[str]
    negated: bool = False
    line: str = ""


def _logical_lines(text: str):
    for line in text.replace("\\\n", " ").splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            yield line


# A comma separates two commands only when an unescaped comma is followed by
# a path, a ``!``, or an alias name; commas inside a regular expression
# ({1,3}) or escaped (``\,``) do not.
_SPEC_SPLIT = re.compile(r"(?<!\\),(?=\s*(?:!|/|[A-Z][A-Z0-9_]*\b|$))")
_TAGS = re.compile(r"^(?:[A-Z_]+:\s*)+")
_RUNAS = re.compile(r"^\([^)]*\)\s*")


def _specs(body: str) -> List[str]:
    return [spec.strip() for spec in _SPEC_SPLIT.split(body) if spec.strip()]


def _rule(spec: str, line: str) -> Rule:
    negated = spec.startswith("!")
    spec = spec.lstrip("!").strip()
    path, _sep, args = spec.partition(" ")
    args = args.strip()
    return Rule(path=path, args=args or None, negated=negated, line=line)


@lru_cache(maxsize=None)
def parse_sudoers(family: str) -> Tuple[Tuple[Rule, ...], Tuple[str, ...]]:
    """``(rules, defaults lines)`` of a family's sudoers file."""
    text = (ROOT / SUDOERS_BY_FAMILY[family]).read_text(encoding="utf-8")
    aliases: Dict[str, List[str]] = {}
    pending: List[Tuple[str, str]] = []
    defaults: List[str] = []
    for line in _logical_lines(text):
        if line.startswith("Defaults"):
            defaults.append(line)
            continue
        if line.startswith("Cmnd_Alias"):
            name, _eq, rest = line[len("Cmnd_Alias") :].partition("=")
            aliases[name.strip()] = _specs(rest)
            continue
        _who, _eq, body = line.partition("=")
        body = _TAGS.sub("", _RUNAS.sub("", body.strip()))
        pending.extend((spec, line) for spec in _specs(body))
    rules = []
    for spec, line in pending:
        for one in aliases.get(spec.lstrip("!").split()[0], [spec]):
            rules.append(_rule(("!" if spec.startswith("!") else "") + one, line))
    return tuple(rules), tuple(defaults)


def _bracket(pattern: str, i: int) -> Tuple[str, int]:
    """A ``[...]`` class at ``i``: (its regex, the index of its ``]``)."""
    end = pattern.find("]", i + 2)
    if end == -1:
        return re.escape("["), i
    body = pattern[i + 1 : end]
    if body.startswith("!"):
        body = "^" + body[1:]
    return "[" + body.replace("\\", "\\\\") + "]", end


def _glob_regex(pattern: str, pathname: bool) -> str:
    """fnmatch(3) as a regular expression (FNM_PATHNAME when ``pathname``)."""
    out, i = [], 0
    simple = {"*": "[^/]*" if pathname else ".*", "?": "[^/]" if pathname else "."}
    while i < len(pattern):
        char = pattern[i]
        if char == "\\" and i + 1 < len(pattern):
            out.append(re.escape(pattern[i + 1]))
            i += 1
        elif char in simple:
            out.append(simple[char])
        elif char == "[":
            piece, i = _bracket(pattern, i)
            out.append(piece)
        else:
            out.append(re.escape(char))
        i += 1
    return "".join(out)


@lru_cache(maxsize=None)
def _compiled(pattern: str, pathname: bool) -> "re.Pattern[str]":
    if pattern.startswith("^") and not pathname:
        # POSIX ERE: ``$`` is the end of the string, never before a newline.
        return re.compile(pattern[:-1] + r"\Z" if pattern.endswith("$") else pattern)
    return re.compile(r"\A" + _glob_regex(pattern, pathname) + r"\Z", re.S)


def _args_match(pattern: Optional[str], arguments: str) -> bool:
    if pattern is None:
        return True
    if pattern == '""':
        return arguments == ""
    return _compiled(pattern, False).search(arguments) is not None


def _path_match(rule_path: str, program: str) -> bool:
    if program.startswith("/"):
        return _compiled(rule_path, True).search(program) is not None
    return rule_path.rsplit("/", 1)[-1] == program


def matching_rules(family: str, argv: Sequence[str]) -> List[Rule]:
    """The (non-negated) rules of ``family``'s sudoers that allow ``argv``."""
    program, arguments = str(argv[0]), " ".join(str(word) for word in argv[1:])
    rules, _defaults = parse_sudoers(family)
    return [
        rule
        for rule in rules
        if not rule.negated
        and _path_match(rule.path, program)
        and _args_match(rule.args, arguments)
    ]


def sudo_allows(family: str, argv: Sequence[str]) -> bool:
    """Would ``sudo -n <argv>`` run as root for the agent's account?"""
    return bool(matching_rules(family, argv))


# --------------------------------------------------------------------- doas

_PERMIT = re.compile(
    r"^permit\s+(?P<opts>(?:\w+\s+)*?)(?P<who>\S+)\s+as\s+root\s+cmd\s+(?P<cmd>\S+)"
    r"(?:\s+args(?P<args>(?:\s+\S+)*))?\s*$"
)


@lru_cache(maxsize=None)
def parse_doas() -> Tuple[Tuple[str, Optional[Tuple[str, ...]], str], ...]:
    """``(cmd, args or None, options)`` for every permit line."""
    found = []
    for line in _logical_lines((ROOT / DOAS_FILE).read_text(encoding="utf-8")):
        match = _PERMIT.match(line)
        assert match, f"unparsed doas line: {line}"
        args = match.group("args")
        found.append(
            (
                match.group("cmd"),
                tuple(args.split()) if args is not None else None,
                match.group("opts").strip(),
            )
        )
    return tuple(found)


def doas_allows(argv: Sequence[str]) -> bool:
    """Would ``doas -n <argv>`` run as root for ``_sysmanage``?"""
    program = str(argv[0])
    words = tuple(str(word) for word in argv[1:])
    for cmd, args, _opts in parse_doas():
        same = cmd == program or (
            not program.startswith("/") and cmd.rsplit("/", 1)[-1] == program
        )
        if same and (args is None or args == words):
            return True
    return False
