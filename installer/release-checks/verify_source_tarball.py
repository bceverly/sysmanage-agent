#!/usr/bin/env python3
# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.
"""Check a published source tarball against the tagged source, file by file.

ROADMAP 28.28, "Release tarball equals git" (the xz lesson: the 2024 backdoor
shipped a build script that was in the release tarball and not in git).

Every regular file and symlink in the tarball must be one of:

  * the file at the same path in the tagged commit, byte for byte;
  * a build product the rules file lists for this channel ("generated"),
    with the reason it is allowed;
  * a copy of a file from another path in the tagged commit ("from:"), for
    example debian/ copied from installer/ubuntu/debian/.

Anything else fails: a tracked file whose bytes differ, a file that is not
in the tagged source and not listed, a device or FIFO, or an unsafe path.
Files of the tagged source that the tarball leaves out are fine (each
channel ships a subset).

The tagged source comes from a manifest, the output of
    git ls-tree -r -z --full-tree <tag> > tree.bin
run by the workflow, so this script never runs git itself.  Standard
library only.

Usage:
    verify_source_tarball.py --tree tree.bin --rules RULES --channel NAME TARBALL...
"""

import argparse
import fnmatch
import hashlib
import sys
import tarfile
from pathlib import PurePosixPath


def load_tree(path):
    """{path: (mode, object id)} from `git ls-tree -r -z` output."""
    tree = {}
    with open(path, "rb") as handle:
        data = handle.read()
    for record in data.split(b"\0"):
        if not record:
            continue
        meta, _, name = record.partition(b"\t")
        mode, kind, oid = meta.decode("ascii").split()
        if kind == "blob":
            tree[name.decode("utf-8", "surrogateescape")] = (mode, oid)
    return tree


def load_rules(path, channel):
    """[(glob, kind, argument, reason)] that apply to this channel, in order."""
    rules = []
    with open(path, encoding="utf-8") as handle:
        lines = handle.readlines()
    for number, raw in enumerate(lines, 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        body, sep, reason = line.partition(" -- ")
        fields = body.split()
        if not sep or len(fields) != 3 or not reason.strip():
            sys.exit(
                f"{path}:{number}: expected '<channels> <glob> <kind> -- <reason>'"
            )
        channels, glob, kind = fields
        if channels != "*" and channel not in channels.split(","):
            continue
        argument = ""
        if kind.startswith("from:"):
            kind, argument = "from", kind[len("from:") :]
        elif kind != "generated":
            sys.exit(f"{path}:{number}: kind must be 'generated' or 'from:<prefix>'")
        rules.append((glob, kind, argument, reason.strip()))
    return rules


def object_id(data, length):
    """The git blob id of data, sha1 (40 hex) or sha256 (64 hex) repositories."""
    algorithm = hashlib.sha256 if length == 64 else hashlib.sha1
    return algorithm(b"blob %d\0" % len(data) + data).hexdigest()


def strip_top(names):
    """The single top-level directory every member shares, or ''."""
    tops = {name.split("/", 1)[0] for name in names if name}
    if len(tops) == 1 and all("/" in n or n in tops for n in names):
        return tops.pop() + "/"
    return ""


def unsafe(name):
    parts = PurePosixPath(name).parts
    return name.startswith("/") or ".." in parts


def match_rule(path, rules):
    for glob, kind, argument, reason in rules:
        if fnmatch.fnmatchcase(path, glob):
            return kind, argument, reason
    return None


def _check_against_tree(path, oid, mode_exec, tree):
    """(status, message) when ``path`` equals the tagged source, else None."""
    if path not in tree:
        return None
    git_mode, git_oid = tree[path]
    if git_oid != oid:
        return None
    if git_mode == "100755" and not mode_exec:
        return "warn", "same bytes, but not executable as in git"
    return "ok", ""


def _check_against_rule(path, oid, tree, rule):
    """(status, message) for a path that matched a build-product rule."""
    kind, argument, reason = rule
    if kind == "generated":
        return "allowed", reason
    source = argument + path.split("/", 1)[1] if "/" in path else argument
    if source in tree and tree[source][1] == oid:
        return "allowed", f"copy of {source}"
    return "fail", f"should be a copy of {source} but is not"


def check_member(path, data, mode_exec, tree, rules, oid_length):
    """Returns (status, message); status is ok / allowed / warn / fail."""
    oid = object_id(data, oid_length)
    same = _check_against_tree(path, oid, mode_exec, tree)
    if same:
        return same
    rule = match_rule(path, rules)
    if rule:
        return _check_against_rule(path, oid, tree, rule)
    if path in tree:
        return "fail", "differs from the tagged source"
    return "fail", "not in the tagged source and not a listed build product"


def _member_data(archive, member):
    """The bytes to hash for ``member``, or None for a special file."""
    if member.issym():
        return member.linkname.encode("utf-8", "surrogateescape")
    if member.isfile() or member.islnk():
        return archive.extractfile(member).read()
    return None


def _record(status, path, message, failures, warnings, counts):
    """File one check_member result under failures, warnings or counts."""
    if status == "fail":
        failures.append((path, message))
    elif status == "warn":
        warnings.append((path, message))
        counts["ok"] += 1
    else:
        counts[status] += 1


def check_tarball(tarball, tree, rules, oid_length):
    failures, warnings, counts = [], [], {"ok": 0, "allowed": 0}
    with tarfile.open(tarball) as archive:
        members = archive.getmembers()
        top = strip_top([m.name.rstrip("/") for m in members])
        for member in members:
            name = member.name.rstrip("/")
            if unsafe(name):
                failures.append((name, "unsafe path"))
                continue
            path = name[len(top) :] if top and name.startswith(top) else name
            if member.isdir() or not path:
                continue
            data = _member_data(archive, member)
            if data is None:
                failures.append((path, "device, FIFO or other special file"))
                continue
            status, message = check_member(
                path, data, bool(member.mode & 0o111), tree, rules, oid_length
            )
            _record(status, path, message, failures, warnings, counts)
    return failures, warnings, counts


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--tree", required=True, help="git ls-tree -r -z output")
    parser.add_argument("--rules", required=True, help="allowed build products")
    parser.add_argument("--channel", required=True, help="obs, copr, launchpad, ...")
    parser.add_argument("tarballs", nargs="+")
    args = parser.parse_args(argv)

    tree = load_tree(args.tree)
    if not tree:
        sys.exit(f"{args.tree}: empty manifest (did git ls-tree run on the tag?)")
    oid_length = len(next(iter(tree.values()))[1])
    rules = load_rules(args.rules, args.channel)

    status = 0
    for tarball in args.tarballs:
        failures, warnings, counts = check_tarball(tarball, tree, rules, oid_length)
        print(
            f"{tarball}: {counts['ok']} file(s) equal the tagged source,"
            f" {counts['allowed']} listed build product(s) or copies,"
            f" {len(failures)} problem(s)"
        )
        for path, message in warnings:
            print(f"::warning::{tarball}: {path}: {message}")
        for path, message in failures:
            print(f"::error::{tarball}: {path}: {message}")
        if failures:
            status = 1
    if status:
        print(
            "\nSOURCE TARBALL DIFFERS FROM THE TAGGED SOURCE.\n"
            "To fix it:\n"
            "  1. Read each ::error:: line above: the path and why it is refused.\n"
            "  2. A file the build changed or added by mistake: fix the build step\n"
            "     that put it in the tarball, then cut a new tag.\n"
            "  3. A deliberate build product: add it to "
            f"{args.rules}\n"
            "     with the channel and the reason, then cut a new tag.\n"
            "  4. Anything you cannot explain: do not publish; treat it as a\n"
            "     possible compromise of the build.",
            file=sys.stderr,
        )
    return status


if __name__ == "__main__":
    sys.exit(main())
