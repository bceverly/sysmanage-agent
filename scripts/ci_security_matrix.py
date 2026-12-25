#!/usr/bin/env python3
# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The security-check matrix of the four repositories, and its drift gate.

ROADMAP 28.31: the same security checks must run the same way in
sysmanage, sysmanage-agent, sysmanage-professional-plus and sysmanage-docs
-- the same tool, the same pinned version, the same mode -- and every
difference is either fixed or written down with its reason.  The inventory
that started this found semgrep at three versions with three pack lists,
safety pinned three ways, bandit unpinned, pip-audit absent from two CIs.

This script reads each repository's workflows, Makefile and pin files and
derives one row per fact (``pin:bandit``, ``ci:semgrep-packs``, ...).  A
fact whose value differs between repositories is DRIFT unless DECLARED
below names the repository that differs and why.  A few things are wrong in
any one repository, declared or not: a tool pinned two ways, a scanner
installed without a pin, the semgrep container a different version from
requirements-semgrep.txt.

The table is committed as ``ci-security-matrix.txt`` (identical in every
repository, like this script; both are synced by
``sysmanage/scripts/sync_supply_chain_tooling.py``).

  --write   regenerate the table (needs all four repositories side by side)
  --check   with the siblings present: fail on undeclared drift, on a
            per-repository problem, or on a stale table.  Alone (CI clones
            one repository): fail when this repository no longer matches
            its own column of the committed table -- a scanner was changed
            without regenerating (and so without declaring) the matrix.
"""

import argparse
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REPOS = (
    "sysmanage",
    "sysmanage-agent",
    "sysmanage-professional-plus",
    "sysmanage-docs",
)
SHORT = {
    "sysmanage": "S",
    "sysmanage-agent": "A",
    "sysmanage-professional-plus": "P",
    "sysmanage-docs": "D",
}
TABLE = "ci-security-matrix.txt"
ABSENT = "-"

# Python tools whose pin must be the same wherever they are installed.
PINNED_TOOLS = (
    "semgrep",
    "safety",
    "safety-schemas",
    "bandit",
    "pip-audit",
    "zizmor",
    "deptry",
    "vulture",
)
# Security actions whose commit pin must be the same everywhere it is used.
SECURITY_ACTIONS = (
    "github/codeql-action/init",
    "github/codeql-action/analyze",
    "github/codeql-action/upload-sarif",
    "advanced-security/dismiss-alerts",
    "trufflesecurity/trufflehog",
    "gitleaks/gitleaks-action",
    "aquasecurity/trivy-action",
    "ossf/scorecard-action",
    "snyk/actions/node",
    "snyk/actions/python",
    "SonarSource/sonarqube-scan-action",
    "step-security/harden-runner",
)

# Every intentional difference: {fact: {repo: reason}}.  A repository named
# here may differ from the others on that fact; every other one must agree.
_PRIVATE = "private repository: rationed self-hosted minutes, manual / tag CI"
DECLARED = {
    "ci:codeql": {
        "sysmanage-professional-plus": "private repository: CodeQL needs GitHub Advanced Security",
    },
    "ci:scorecard": {
        "sysmanage-professional-plus": "private repository: Scorecard rates public repositories"
    },
    "ci:trufflehog": {
        "sysmanage-professional-plus": "OPEN: no secret scan in CI yet (local make security-secrets grep)",
    },
    "ci:gitleaks": {
        "sysmanage": "advisory, tag-only second opinion in pen-tests.yml; TruffleHog is the gate",
    },
    "ci:trivy": {
        "sysmanage": "advisory filesystem scan in security.yml (main, pull requests, weekly) (OPEN: agent ships packages too)",
    },
    "ci:snyk": {
        "sysmanage": "advisory enrichment, needs SNYK_TOKEN; Safety + pip-audit + OSV + npm audit gate",
        "sysmanage-agent": "advisory enrichment, needs SNYK_TOKEN; Safety + pip-audit + OSV gate",
    },
    "ci:sonarcloud": {
        "sysmanage": "advisory quality gate on push to main (public repositories only)",
        "sysmanage-agent": "advisory quality gate on push to main (public repositories only)",
    },
    "ci:npm-audit": {
        "sysmanage": "the server's frontend, gating at high, expiring ignores in"
        " frontend/.npm-audit-ignore.yml"
        " (OPEN: the Pro+ frontend lockfile is audited nowhere in CI)",
    },
    "ci:eslint-security": {
        "sysmanage": "the server's frontend, gating at zero errors and warnings"
        " (OPEN: Pro+ runs it in make security-frontend only)",
    },
    "ci:safety": {
        "sysmanage-docs": "no Python application dependencies; OSV-Scanner covers its lockfiles"
    },
    "ci:pip-audit": {
        "sysmanage-docs": "no Python application dependencies; OSV-Scanner covers its lockfiles"
    },
    "ci:osv-shipped": {
        "sysmanage-docs": "ships no locked dependencies (a static site); analyze-osv gates"
        " its build tooling",
    },
    "ci:bandit": {
        "sysmanage-docs": "OPEN: bandit runs in make lint only (scripts/ and screenshots/)"
    },
    "ci:semgrep-codebase": {
        "sysmanage-docs": "no product code: the rules cover the server, agent and Pro+ routes"
        " and command handlers (ROADMAP 28.7)",
    },
    "ci:semgrep-cloud": {
        "sysmanage-professional-plus": "private repository: no Semgrep App token in CI",
        "sysmanage-docs": "no Semgrep App token here; the registry packs and the backdoor rules gate",
    },
    "local:pip-audit": {
        "sysmanage-docs": "no Python application dependencies; OSV-Scanner covers its lockfiles"
    },
    "ci:pylint": {"sysmanage-docs": "OPEN: pylint runs in make lint only"},
    "trigger:security-ci": {
        "sysmanage-professional-plus": _PRIVATE,
        "sysmanage-docs": "no ci.yml / security.yml: each docs check is its own push + PR workflow",
    },
    "local:bandit-config": {
        "sysmanage-agent": "skips need reasons: .bandit (subprocess-heavy agent: B603/B607)",
        "sysmanage-docs": "skips need reasons: .bandit (generated seed SQL: B608)",
    },
    "trigger:supply-chain": {"sysmanage-professional-plus": _PRIVATE},
    "pin:safety": {"sysmanage-docs": "safety does not run here (see ci:safety)"},
    "pin:safety-schemas": {
        "sysmanage-docs": "safety does not run here (see ci:safety)"
    },
    "pin:pip-audit": {
        "sysmanage-docs": "pip-audit does not run here (see ci:pip-audit)"
    },
}

PIN_RE = re.compile(
    r"^\s*([A-Za-z0-9_.-]+)\s*((?:==|>=|<=|~=|!=|<|>)[^;#\s]+(?:\s*,\s*[<>=!~]=?[^;#\s,]+)*)"
)
USES_RE = re.compile(r"uses:\s*([A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+)@([0-9a-f]{40})")
IMAGE_RE = re.compile(r"semgrep/semgrep:([0-9.]+)@sha256:([0-9a-f]{64})")
PIP_LINE_RE = re.compile(r"(?:\bpip3?|-m pip)\s+install\b(.*)")
AUDIT_RE = re.compile(r"npm audit[^\n]*--audit-level=(\w+)")


def _read(path):
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def workflow_texts(repo_dir):
    """{relative name: text} for every workflow and local action."""
    out = {}
    for pattern in ("workflows/*.yml", "workflows/*.yaml", "actions/*/action.yml"):
        for path in sorted((repo_dir / ".github").glob(pattern)):
            out[path.relative_to(repo_dir).as_posix()] = _read(path)
    return out


def requirement_pins(repo_dir):
    """{tool: {spec, ...}} from every requirements*.txt at the root."""
    pins = {}
    for path in sorted(repo_dir.glob("requirements*.txt")):
        for line in _read(path).splitlines():
            match = PIN_RE.match(line)
            if not match:
                bare = line.split("#", 1)[0].split(";", 1)[0].strip().lower()
                if bare in PINNED_TOOLS:
                    pins.setdefault(bare, set()).add("unpinned")
                continue
            name = match.group(1).lower()
            if name in PINNED_TOOLS:
                pins.setdefault(name, set()).add(match.group(2).replace(" ", ""))
    return pins


def workflow_pip_installs(texts):
    """[(file, tool, spec-or-None)] for scanner tools named in pip install lines."""
    found = []
    for name, text in texts.items():
        for line in text.splitlines():
            found.extend((name, tool, spec) for tool, spec in _pip_line_tools(line))
    return found


def _pip_line_tools(line):
    """[(tool, spec-or-None)] for scanner tools in one pip install line."""
    if line.strip().startswith("#"):
        return []
    match = PIP_LINE_RE.search(line)
    if not match:
        return []
    out = []
    for token in match.group(1).replace("'", " ").replace('"', " ").split():
        pin = PIN_RE.match(token)
        tool = (pin.group(1) if pin else token).lower()
        if tool in PINNED_TOOLS:
            out.append((tool, pin.group(2) if pin else None))
    return out


def _mode(text, gate_marker, advisory_marker=None):
    """'gating' / 'advisory' / ABSENT for one check in the workflow text."""
    if not re.search(gate_marker, text):
        return ABSENT
    if advisory_marker and re.search(advisory_marker, text):
        return "advisory"
    return "gating"


def _advisory(text, needle):
    """'advisory' when ``needle`` occurs in the workflow text, else ABSENT."""
    return "advisory" if needle in text else ABSENT


def _triggers(text):
    """Compact trigger list of one workflow ('push,pull_request,...')."""
    block = re.search(r"^on:\s*\n((?:[ \t].*\n|\s*\n)+)", text, re.M)
    if not block:
        return ABSENT
    keys = re.findall(r"^  ([a-z_]+):", block.group(1), re.M)
    return ",".join(sorted(set(keys))) or ABSENT


def _job_block(text, job):
    """The text of one top-level job (empty when absent)."""
    match = re.search(rf"^  {re.escape(job)}:\n((?:    .*\n|\s*\n)+)", text, re.M)
    return match.group(1) if match else ""


def ci_facts(texts):
    """The ci:* facts: is each check in CI, and does it gate?"""
    every = "\n".join(texts.values())
    facts = {
        "ci:semgrep-packs": _mode(every, r"run_semgrep_packs\.py"),
        "ci:semgrep-backdoor": _mode(every, r"run_backdoor_rules\.py"),
        "ci:semgrep-codebase": _mode(every, r"run_codebase_rules\.py"),
        "ci:semgrep-cloud": _advisory(every, "semgrep ci "),
        "ci:bandit": _mode(every, r"-m bandit|\bbandit -r"),
        "ci:safety": _mode(every, r"safety\"? scan --output screen"),
        "ci:pip-audit": _mode(every, r"check_python_deps\.py"),
        "ci:codeql": _advisory(every, "codeql-action/init"),
        "ci:trufflehog": _mode(every, r"trufflesecurity/trufflehog"),
        "ci:gitleaks": _advisory(every, "gitleaks-action"),
        "ci:trivy": _advisory(every, "trivy-action"),
        "ci:scorecard": _advisory(every, "scorecard-action"),
        "ci:snyk": _advisory(every, "snyk/actions"),
        "ci:sonarcloud": _advisory(every, "sonarqube-scan-action"),
        "ci:workflows-lint": _mode(every, r"make lint-workflows"),
        "ci:hidden-opaque": _mode(every, r"make lint-hidden-chars"),
        "ci:malware-self-match": _mode(every, r"make lint-malware-self-match"),
        # analyze-osv scans every requirements file (ranges and dev tools);
        # a count until the Makefile lists osv in SUPPLY_GATING (collect()
        # then records it as gating).  lint-osv-shipped gates what ships.
        "ci:osv": _advisory(every, "make analyze-osv"),
        "ci:osv-shipped": _mode(every, r"make lint-osv-shipped"),
        "ci:lucky13": _mode(every, r"lucky13"),
        "ci:security-matrix": _mode(every, r"ci_security_matrix\.py --check"),
    }
    levels = sorted(set(AUDIT_RE.findall(every)))
    audit_mode = "gating:" if "check_npm_audit.py" in every else "advisory:"
    facts["ci:npm-audit"] = audit_mode + "/".join(levels) if levels else ABSENT
    facts["ci:eslint-security"] = _mode(
        every, r"eslint\.security\.config", r"eslint\.security\.config[^\n]*\|\| true"
    )
    pylint = re.findall(r"-m pylint [^\n]*", every)
    if not pylint:
        facts["ci:pylint"] = ABSENT
    elif any("--fail-under" in line for line in pylint):
        facts["ci:pylint"] = "score-threshold"
    else:
        facts["ci:pylint"] = "gating"
    supply = texts.get(".github/workflows/supply-chain.yml", "")
    advisory_job = _job_block(supply, "advisory")
    facts["supply:continue-on-error"] = (
        "yes" if "continue-on-error: true" in advisory_job else "no"
    )
    return facts


def trigger_facts(texts):
    """When the security workflows run."""
    security = [
        texts.get(".github/workflows/security.yml", ""),
        texts.get(".github/workflows/ci.yml", ""),
    ]
    found = set()
    for text in security:
        if text:
            found.update(_triggers(text).split(","))
    found.discard(ABSENT)
    supply = texts.get(".github/workflows/supply-chain.yml", "")
    return {
        "trigger:security-ci": (
            "pr+push" if {"push", "pull_request"} <= found else "manual/tag"
        ),
        "trigger:supply-chain": _triggers(supply) if supply else ABSENT,
    }


def _bandit_config(repo_dir, make):
    """How bandit gets its settings: '.bandit', 'cli', or IGNORED."""
    if "bandit" not in make:
        return ABSENT
    if "--ini .bandit" in make:
        return ".bandit"
    return "IGNORED .bandit" if (repo_dir / ".bandit").is_file() else "cli"


def supply_gating(repo_dir):
    """The analyzers the Makefile's SUPPLY_GATING makes fail on a finding."""
    found = re.search(r"^SUPPLY_GATING\s*:?=(.*)$", _read(repo_dir / "Makefile"), re.M)
    return set(found.group(1).split()) if found else set()


def local_facts(repo_dir):
    """What `make security` / `make lint` run locally."""
    make = _read(repo_dir / "Makefile") + "\n" + _read(repo_dir / "supply-chain.mk")
    return {
        "local:semgrep-packs": _mode(make, r"run_semgrep_packs\.py"),
        "local:pip-audit": _mode(make, r"check_python_deps\.py"),
        "local:bandit-config": _bandit_config(repo_dir, make),
    }


def action_facts(texts):
    """{action:<name>: sha12} for the security actions (several = drift)."""
    shas = {}
    for text in texts.values():
        for name, sha in USES_RE.findall(text):
            if name in SECURITY_ACTIONS:
                shas.setdefault(name, set()).add(sha[:12])
    return {f"action:{name}": "+".join(sorted(v)) for name, v in shas.items()}


def _pin_facts(pins, facts, problems):
    """pin:* facts, and a problem for a tool pinned twice or not with ==."""
    for tool, specs in sorted(pins.items()):
        facts[f"pin:{tool}"] = "+".join(sorted(specs))
        if len(specs) > 1:
            problems.append(f"{tool} is pinned more than one way: {sorted(specs)}")
        if "unpinned" in specs or not any(s.startswith("==") for s in specs):
            problems.append(f"{tool} is not pinned with == in requirements*.txt")


def _image_facts(texts, pins, facts, problems):
    """image:semgrep, which must be the version requirements-semgrep.txt pins."""
    images = set()
    for text in texts.values():
        images.update(IMAGE_RE.findall(text))
    facts["image:semgrep"] = "+".join(sorted(tag for tag, _ in images)) or ABSENT
    if len(images) > 1:
        problems.append(f"the workflows run several semgrep images: {sorted(images)}")
    semgrep_pin = pins.get("semgrep", set())
    for tag, _ in images:
        if semgrep_pin and {f"=={tag}"} != semgrep_pin:
            problems.append(
                f"the semgrep container is {tag} but requirements-semgrep.txt"
                f" says {sorted(semgrep_pin)}: bump them together"
            )


def _pip_problems(texts, pins, problems):
    """A scanner installed in a workflow without the requirements' pin."""
    for name, tool, spec in workflow_pip_installs(texts):
        if spec is None:
            problems.append(f"{name}: installs {tool} without a pin")
        elif tool in pins and spec not in pins[tool]:
            problems.append(
                f"{name}: installs {tool}{spec}, requirements say {sorted(pins[tool])}"
            )


def collect(repo_dir):
    """(facts, problems) for one repository checkout."""
    texts = workflow_texts(repo_dir)
    facts, problems = {}, []
    pins = requirement_pins(repo_dir)
    _pin_facts(pins, facts, problems)
    _image_facts(texts, pins, facts, problems)
    _pip_problems(texts, pins, problems)
    facts.update(ci_facts(texts))
    facts.update(trigger_facts(texts))
    facts.update(local_facts(repo_dir))
    facts.update(action_facts(texts))
    if facts["ci:osv"] == "advisory" and "osv" in supply_gating(repo_dir):
        facts["ci:osv"] = "gating"
    if facts["local:bandit-config"].startswith("IGNORED"):
        problems.append(".bandit exists but bandit is never run with --ini .bandit")
    return facts, problems


def _comparable(fact, values):
    """The repositories whose value for ``fact`` must agree."""
    declared = DECLARED.get(fact, {})
    keep = {}
    for repo, value in values.items():
        if repo in declared:
            continue
        if value == ABSENT and fact.split(":", 1)[0] in ("pin", "action"):
            continue  # a tool or action a repository does not use
        keep[repo] = value
    return keep


def drift(all_facts):
    """[(fact, {repo: value})] for every undeclared difference."""
    out = []
    names = sorted({fact for facts in all_facts.values() for fact in facts})
    for fact in names:
        values = {repo: all_facts[repo].get(fact, ABSENT) for repo in all_facts}
        if len(set(_comparable(fact, values).values())) > 1:
            out.append((fact, values))
    return out


def stale_declarations(all_facts):
    """Declared differences that no longer differ (the declaration can go)."""
    out = []
    for fact, repos in DECLARED.items():
        values = {repo: all_facts[repo].get(fact, ABSENT) for repo in all_facts}
        others = {v for r, v in values.items() if r not in repos}
        for repo in repos:
            if repo in values and others == {values[repo]}:
                out.append(f"{fact} is declared for {repo} but no longer differs")
    return out


def render(all_facts):
    """The committed table."""
    names = sorted({fact for facts in all_facts.values() for fact in facts})
    lines = [
        "# Copyright (c) 2024-2026 Bryan Everly",
        "# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).",
        "# See the LICENSE file in the project root for the full terms.",
        "",
        "# Generated by scripts/ci_security_matrix.py --write: do not edit by hand.",
        "# One row per security fact; columns S A P D = sysmanage, sysmanage-agent,",
        "# sysmanage-professional-plus, sysmanage-docs.  '-' = absent.  The last",
        "# column is the declared reason for a repository that differs (ROADMAP 28.31).",
        "fact | " + " | ".join(SHORT[r] for r in REPOS) + " | declared",
    ]
    for fact in names:
        cells = [all_facts.get(repo, {}).get(fact, ABSENT) for repo in REPOS]
        reasons = "; ".join(
            f"{SHORT[r]}: {why}" for r, why in DECLARED.get(fact, {}).items()
        )
        lines.append(" | ".join([fact] + cells + [reasons or ABSENT]))
    return "\n".join(lines) + "\n"


def body(text):
    """``text`` without its leading license header (the synced part)."""
    lines = text.splitlines(keepends=True)
    index = 0
    while index < len(lines) and lines[index].startswith("#"):
        index += 1
    return "".join(lines[index:])


def parse_table(text):
    """{fact: {repo: value}} from a committed table."""
    rows = {}
    for line in text.splitlines():
        if not line or line.startswith("#") or line.startswith("fact |"):
            continue
        cells = [cell.strip() for cell in line.split(" | ")]
        if len(cells) < len(REPOS) + 1:
            continue
        rows[cells[0]] = dict(zip(REPOS, cells[1 : len(REPOS) + 1]))
    return rows


def _siblings():
    """{repo: path} for the repositories checked out beside this one."""
    found = {}
    for repo in REPOS:
        path = ROOT if ROOT.name == repo else ROOT.parent / repo
        if path.is_dir() and (path / ".github").is_dir():
            found[repo] = path
    return found


def _fix_hint():
    return (
        "To fix it:\n"
        "  1. Fix the difference (same tool, same pin, same mode), or, if it is\n"
        "     intentional, add it to DECLARED in scripts/ci_security_matrix.py\n"
        "     (in sysmanage) with the reason.\n"
        "  2. In sysmanage, with the four repositories side by side, run:\n"
        "       python3 scripts/ci_security_matrix.py --write\n"
        "       python3 scripts/sync_supply_chain_tooling.py\n"
        "  3. Commit the script and ci-security-matrix.txt in every repository."
    )


def check_full(found):
    """Exit status of --check with every sibling present."""
    all_facts, failures = {}, []
    for repo, path in found.items():
        facts, problems = collect(path)
        all_facts[repo] = facts
        failures += [f"{repo}: {p}" for p in problems]
    for fact, values in drift(all_facts):
        cells = ", ".join(f"{SHORT[r]}={v}" for r, v in values.items())
        failures.append(f"undeclared difference in {fact}: {cells}")
    failures += stale_declarations(all_facts)
    if body(_read(ROOT / TABLE)) != body(render(all_facts)):
        failures.append(f"{TABLE} is stale (regenerate it)")
    return _report(failures)


def check_single(repo):
    """Exit status of --check in a lone checkout (CI)."""
    facts, failures = collect(ROOT)
    committed = parse_table(_read(ROOT / TABLE))
    if not committed:
        failures.append(f"{TABLE} is missing or empty")
    for fact in sorted(set(facts) | set(committed)):
        have = facts.get(fact, ABSENT)
        want = committed.get(fact, {}).get(repo, ABSENT)
        if have != want:
            failures.append(f"{fact}: this repository has {have}, {TABLE} says {want}")
    return _report(failures)


def _report(failures):
    if not failures:
        print("OK: the security checks match the declared matrix")
        return 0
    print("SECURITY MATRIX DRIFT (ROADMAP 28.31):", file=sys.stderr)
    for line in failures:
        print(f"  - {line}", file=sys.stderr)
    print(_fix_hint(), file=sys.stderr)
    return 1


def main(argv=None):
    """Entry point; returns the process exit status."""
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--write", action="store_true", help="regenerate the table")
    group.add_argument("--check", action="store_true", help="fail on drift")
    parser.add_argument(
        "--repo", help="this repository's name (default: directory name)"
    )
    args = parser.parse_args(argv)
    repo = args.repo or ROOT.name
    found = _siblings()
    if args.write:
        if len(found) != len(REPOS):
            print(
                "ERROR: --write needs all four repositories side by side.",
                file=sys.stderr,
            )
            return 2
        all_facts = {r: collect(p)[0] for r, p in found.items()}
        (ROOT / TABLE).write_text(render(all_facts), encoding="utf-8")
        print(f"wrote {TABLE}")
        return 0
    if len(found) == len(REPOS):
        return check_full(found)
    if repo not in REPOS:
        print(f"ERROR: unknown repository {repo!r}; pass --repo.", file=sys.stderr)
        return 2
    return check_single(repo)


if __name__ == "__main__":
    sys.exit(main())
