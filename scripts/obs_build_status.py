#!/usr/bin/env python3
# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Explain an openSUSE Build Service result: why each repository failed.

``osc results`` prints only a state per repository and processor
("unresolvable", "broken", "failed").  The reason -- for unresolvable,
"nothing provides systemd-rpm-macros" -- sits in the <details> of the
build service's _result XML.  This prints it, and with --github as a
workflow error annotation that names the missing package.

  # deploy-obs, with osc's credentials:
  osc api "/build/home:USER/_result?package=sysmanage" > result.xml
  python3 scripts/obs_build_status.py --package sysmanage --xml result.xml --github

  # anyone, no credentials (OBS's public read API):
  python3 scripts/obs_build_status.py --project home:bryaneverly --package sysmanage

Exit status: 0 nothing failed, 1 something failed (explained), 2 the
results could not be read.
"""

import argparse
import re
import sys
import urllib.parse
import urllib.request

from defusedxml import ElementTree

PUBLIC_RESULT = (
    "https://api.opensuse.org/public/build/{project}/_result?package={package}"
)
BAD_STATES = ("unresolvable", "broken", "failed")
_MISSING = re.compile(r"nothing provides ([^,]+?)( needed by [^,]+)?(?:,|$)")


def parse_results(text, package=None):
    """[(repository, arch, state, details)] from a _result XML document."""
    root = ElementTree.fromstring(text)
    out = []
    for result in root.iter("result"):
        for status in result.findall("status"):
            if package and status.get("package") != package:
                continue
            details = status.findtext("details") or status.get("details") or ""
            out.append(
                (
                    result.get("repository", "?"),
                    result.get("arch", "?"),
                    status.get("code", "?"),
                    " ".join(details.split()),
                )
            )
    return out


def missing_names(details, indirect=None):
    """Names in "nothing provides X[ needed by Y]" details, first seen first.

    indirect=True keeps only the ones another package needs (the OBS
    repository is incomplete), False only the ones the spec itself names,
    None both.
    """
    seen = []
    for name, needed_by in _MISSING.findall(details or ""):
        name = name.strip()
        if indirect is not None and bool(needed_by) != indirect:
            continue
        if name and name not in seen:
            seen.append(name)
    return seen


def explain(state, details):
    """What a bad state means and what to change, in plain steps."""
    if state == "unresolvable":
        direct = missing_names(details, indirect=False)
        indirect = missing_names(details, indirect=True)
        parts = []
        if direct:
            parts.append(
                f"no package in this OBS repository provides {', '.join(direct)}, "
                "which the spec asks for. Fix: change that BuildRequires / Requires "
                "to the name this distribution uses (search its repodata), under a "
                "conditional for this distribution, then release again."
            )
        if indirect:
            parts.append(
                f"a package OBS pulled in needs {', '.join(indirect)}, which this "
                "OBS repository does not carry (the repository is incomplete, not "
                "the spec). Fix: in the OBS project's Repositories page add the "
                "distribution's update repository to this repository's path, or "
                "build against a newer snapshot."
            )
        if not parts:
            parts.append(
                f"OBS gave this reason: {details or 'none'}. Fix the spec's "
                "BuildRequires for this distribution."
            )
        return "OBS cannot install the build dependencies: " + " Also, ".join(parts)
    if state == "broken":
        return (
            "OBS could not start the build; the package sources are unusable ("
            + (details or "no reason given")
            + "). Fix: check the files committed to the OBS package (spec, tarballs)."
        )
    return "The build ran and failed; its build log says where."


def report(rows, package, github=False, out=None):
    """Print the bad rows; returns how many there were."""
    out = out or sys.stdout
    bad = [r for r in rows if r[2] in BAD_STATES]
    for repo, arch, state, details in bad:
        reason = f": {details}" if details else ""
        if github:
            title = f"OBS {package} {repo}/{arch} {state}"
            out.write(
                f"::error title={title}::{state}{reason} -- {explain(state, details)}\n"
            )
        else:
            out.write(f"{package} {repo}/{arch}: {state}{reason}\n")
            out.write(f"    {explain(state, details)}\n")
    if bad:
        out.write(summary(bad, package, github) + "\n")
    return len(bad)


def summary(bad, package, github=False):
    """One line naming every failed repository and every missing name."""
    where = ", ".join(f"{repo}/{arch} {state}" for repo, arch, state, _ in bad)
    missing = []
    for _, _, _, details in bad:
        missing += [n for n in missing_names(details) if n not in missing]
    what = (
        f"missing build dependencies: {', '.join(missing)}"
        if missing
        else "no missing dependency reported; read the build log of each failed repository"
    )
    prefix = f"::error title=OBS {package} build failed::" if github else ""
    return f"{prefix}OBS {package}: {len(bad)} repository build(s) failed ({where}); {what}."


def fetch_public(project, package, timeout=30):
    """OBS's public _result for one package (no credentials needed)."""
    url = PUBLIC_RESULT.format(
        project=urllib.parse.quote(project, safe=":"),
        package=urllib.parse.quote(package),
    )
    req = urllib.request.Request(url, headers={"User-Agent": "sysmanage-obs-status"})
    # A fixed https:// URL (PUBLIC_RESULT), never a user-supplied scheme.
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # nosec B310 # nosemgrep
        return resp.read().decode("utf-8", "replace")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n", 1)[0])
    parser.add_argument("--package", required=True, help="OBS package name")
    parser.add_argument(
        "--xml", help="a saved _result XML (osc api /build/PROJECT/_result?package=...)"
    )
    parser.add_argument(
        "--project", default="home:bryaneverly", help="OBS project (public fetch)"
    )
    parser.add_argument(
        "--github", action="store_true", help="GitHub Actions ::error annotations"
    )
    args = parser.parse_args(argv)
    try:
        if args.xml:
            with open(args.xml, encoding="utf-8") as handle:
                text = handle.read()
        else:
            text = fetch_public(args.project, args.package)
        rows = parse_results(text, args.package)
    except (OSError, ElementTree.ParseError) as exc:
        print(
            f"OBS results for {args.package} could not be read: {exc}", file=sys.stderr
        )
        return 2
    if not rows:
        print(f"OBS returned no build results for {args.package}.", file=sys.stderr)
        return 2
    for repo, arch, state, _ in rows:
        print(f"  {repo:24} {arch:10} {state}")
    return 1 if report(rows, args.package, github=args.github) else 0


if __name__ == "__main__":
    sys.exit(main())
