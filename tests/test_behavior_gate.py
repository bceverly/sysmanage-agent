# Copyright (c) 2024-2027 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The behavior-diff release gate (ROADMAP 28.28, Bryan 2026-12-23).

scripts/behavior_gate.py reads malcontent's JSON diff and refuses a new HIGH
or CRITICAL capability that behavior-explained.txt does not explain; the
behavior-gate job runs it before the release publishes anything.  The
report shapes below are malcontent v1.28.5's own (the pinned image, run on
2026-12-26 over a planted reverse shell in a source file and in a package).
Same file in sysmanage and sysmanage-agent.
"""

import importlib.util
import json
import re
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parents[1]
WORKFLOW = REPO / ".github/workflows/build-and-release.yml"
SEP = "\u2234"


def _load():
    spec = importlib.util.spec_from_file_location(
        "behavior_gate", REPO / "scripts" / "behavior_gate.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


gate = _load()


def _behavior(level, rule, added=None):
    found = {"RiskLevel": level, "ID": rule, "Description": f"{rule} found"}
    if added is not None:
        found["DiffAdded"] = added
    return found


REPORT = {
    "Diff": {
        "Added": {
            f"/mal/new {SEP} /mal/new/source/b.sh": {
                "Path": "/mal/new/source/b.sh",
                "Behaviors": [
                    _behavior("CRITICAL", "exec/shell/bash_dev_tcp"),
                    _behavior("MEDIUM", "exec/shell/exec"),
                ],
            }
        },
        "Removed": {
            f"/mal/old {SEP} /mal/old/source/c.sh": {
                "Path": "/mal/old/source/c.sh",
                "Behaviors": [_behavior("CRITICAL", "exec/shell/bash_dev_tcp")],
            }
        },
        "Modified": {
            f"/mal/new {SEP} /mal/new/pkg_VERSION.tgz {SEP} /opt/run.sh": {
                "Path": f"/mal/new/pkg_VERSION.tgz {SEP} /opt/run.sh",
                "PreviousRiskLevel": "NONE",
                "RiskLevel": "HIGH",
                "Behaviors": [
                    _behavior("HIGH", "impact/remote_access/reverse_shell", True),
                    _behavior("HIGH", "net/download", None),
                    _behavior("MEDIUM", "net/socket/connect", True),
                ],
            }
        },
    }
}


def test_only_new_high_and_critical_capabilities_count():
    found = gate.findings(REPORT)
    assert [(path, rule, level) for path, rule, level, _ in found] == [
        (f"pkg_VERSION.tgz {SEP} /opt/run.sh", "impact/remote_access/reverse_shell", "HIGH"),
        ("source/b.sh", "exec/shell/bash_dev_tcp", "CRITICAL"),
    ]  # fmt: skip
    # Removed files never count; a behavior the old file already had (no
    # DiffAdded) does not either; medium only with --min-risk medium.
    medium = gate.findings(REPORT, minimum=gate.LEVELS["MEDIUM"])
    assert ("source/b.sh", "exec/shell/exec") in [(f[0], f[1]) for f in medium]


def _run(tmp_path, explained=None, report=None):
    path = tmp_path / "report.json"
    path.write_text(json.dumps(report or REPORT), encoding="utf-8")
    explained_path = tmp_path / "behavior-explained.txt"
    if explained is not None:
        explained_path.write_text(explained, encoding="utf-8")
    return gate.main([str(path), "--explained", str(explained_path)])


def test_an_unexplained_capability_fails_with_the_fix(tmp_path, capsys):
    assert _run(tmp_path) == 1
    out = capsys.readouterr().out
    assert "exec/shell/bash_dev_tcp  source/b.sh" in out
    assert "stops the release before anything is published" in out
    assert "<path glob> <behavior id> <why this release needs it>" in out


def test_explained_capabilities_pass(tmp_path, capsys):
    explained = (
        "# comment\n\n"
        "source/b.sh exec/shell/* test fixture for the shell scanner\n"
        "pkg_VERSION.tgz*/opt/run.sh impact/remote_access/* the support tunnel\n"
    )
    assert _run(tmp_path, explained) == 0
    out = capsys.readouterr().out
    assert "[explained] CRITICAL exec/shell/bash_dev_tcp source/b.sh" in out
    assert "[OK] no unexplained capability at high or above (2 new" in out


def test_a_partial_explanation_still_fails(tmp_path, capsys):
    assert _run(tmp_path, "source/b.sh exec/shell/* fixture\n") == 1
    assert "reverse_shell" in capsys.readouterr().out


def test_an_explanation_needs_a_reason(tmp_path, capsys):
    assert _run(tmp_path, "source/b.sh exec/shell/*\n") == 2
    assert "needs '<path glob> <behavior id glob> <reason>'" in capsys.readouterr().err


def test_a_report_that_is_not_a_diff_is_refused(tmp_path):
    assert _run(tmp_path, report={"Files": {}}) == 2
    assert _run(tmp_path, report={"Diff": {"Added": {}}}) == 0


def test_the_committed_explanations_parse():
    gate.read_explained(REPO / "behavior-explained.txt")


def _jobs():
    return yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))["jobs"]


def test_the_release_waits_for_the_gate_on_a_tag():
    jobs = _jobs()
    release = jobs["release"]
    assert "behavior-gate" in release["needs"]
    assert "needs.behavior-gate.result == 'success'" in release["if"]
    job = jobs["behavior-gate"]
    assert "continue-on-error" not in job
    assert job["if"].startswith(
        "${{ !cancelled() && startsWith(github.ref, 'refs/tags/')"
    )


# Jobs with the `release` environment that only build and sign (Windows and
# macOS signing secrets): what they make reaches users through release or
# attach-macos-late, which wait for the gate.
_BUILD_ONLY = re.compile(r"^build-")


def _waits_for(jobs, name, target, seen=None):
    """True when job NAME cannot succeed unless TARGET succeeded first."""
    seen = set() if seen is None else seen
    needs = jobs[name].get("needs", [])
    needs = [needs] if isinstance(needs, str) else needs
    cond = str(jobs[name].get("if", ""))
    for need in needs:
        if need in seen:
            continue
        seen.add(need)
        gated = not cond or f"needs.{need}.result == 'success'" in cond
        if gated and (need == target or _waits_for(jobs, need, target, seen)):
            return True
    return False


def test_every_publishing_job_waits_for_the_gate():
    """A job holding the release secrets publishes; none may skip the gate.

    deploy-launchpad needed only the builds until 2026-12-27, so a tag's
    source package reached the PPA before the behavior diff had looked.
    """
    jobs = _jobs()
    publishers = [
        name
        for name, job in jobs.items()
        if job.get("environment") == "release" and not _BUILD_ONLY.match(name)
    ]
    assert "release" in publishers and "deploy-launchpad" in publishers
    missing = [n for n in publishers if not _waits_for(jobs, n, "behavior-gate")]
    assert not missing, f"publish without the behavior gate: {missing}"


def test_the_gate_compares_only_packages_both_releases_have():
    steps = {s.get("name"): s for s in _jobs()["behavior-gate"]["steps"]}
    gather = steps["Gather both sides"]["run"]
    assert "git archive --format=tar HEAD" in gather
    assert '--strip-components=1 -C "$base/old/source"' in gather
    assert 'if [ -f "$base/prev/$old_name" ]; then' in gather
    diff = steps["Diff with malcontent and gate"]["run"]
    assert "--min-risk medium" in diff and "--file-risk-increase" in diff
    assert "--min-risk high --advisory medium" in diff
    assert "scripts/behavior_gate.py" in diff
    assert 'exit "$status"' in diff


@pytest.mark.skipif(
    not sys.platform.startswith("linux"),
    reason="runs the job's pipeline as the Ubuntu runner does (bash, GNU sort -V); "
    "the BSD test VMs have neither in /usr/bin:/bin",
)
def test_the_gate_compares_with_the_newest_published_release_below_the_tag():
    """Tags whose release run has not published (v3.16.1.23-.48 on
    2026-12-26) have no release: the gate takes the newest published
    release older than the tag, by version, never a newer one."""
    workflow = WORKFLOW.read_text(encoding="utf-8")
    job = workflow[workflow.index("\n  behavior-gate:\n") :]
    start = job.index("--json tagName --jq '.[].tagName'")
    pipeline = job[start : job.index("|| true)", start)]
    pipeline = pipeline.split("\\\n", 1)[1].replace("\\\n", "")
    script = f'printf "%s\\n" "$@" {pipeline}'

    def prev(tag, *published):
        result = subprocess.run(  # noqa: S603 - fixed argv, test input
            ["bash", "-c", script, "prev", *published],
            env={"TAG": tag, "PATH": "/usr/bin:/bin"},
            capture_output=True,
            text=True,
            check=False,
        )
        return result.stdout.strip()

    assert prev("v3.16.1.49", "v3.16.1.22", "v3.16.1.21") == "v3.16.1.22"
    assert prev("v3.16.1.49", "v3.16.1.50", "v3.16.1.22") == "v3.16.1.22"
    assert prev("v3.16.1.49", "v3.16.1.49", "v3.16.1.22") == "v3.16.1.22"
    assert prev("v3.16.1.100", "v3.16.1.9") == "v3.16.1.9"
    assert prev("v3.16.1.49") == ""


def test_advisory_lists_the_lower_levels_without_failing(tmp_path, capsys):
    """One malcontent run at medium serves both: the gate at high, and the
    medium capabilities as a note (ROADMAP 28.38, "One behavior comparison")."""
    path = tmp_path / "report.json"
    path.write_text(json.dumps(REPORT), encoding="utf-8")
    explained = tmp_path / "behavior-explained.txt"
    explained.write_text(
        "source/b.sh exec/shell/* fixture\n"
        "pkg_VERSION.tgz*/opt/run.sh impact/remote_access/* the support tunnel\n",
        encoding="utf-8",
    )
    argv = [str(path), "--explained", str(explained), "--advisory", "medium"]
    assert gate.main(argv) == 0
    out = capsys.readouterr().out
    assert "[advisory] 2 new capabilities at medium and up" in out
    assert "MEDIUM   exec/shell/exec  source/b.sh" in out
    assert "net/socket/connect" in out
    # The gate's own result is unchanged by the advisory list.
    assert "[OK] no unexplained capability at high or above (2 new" in out


def test_advisory_never_turns_a_failure_into_a_pass(tmp_path, capsys):
    path = tmp_path / "report.json"
    path.write_text(json.dumps(REPORT), encoding="utf-8")
    argv = [str(path), "--explained", str(tmp_path / "none.txt"), "--advisory", "low"]
    assert gate.main(argv) == 1
    assert "[advisory]" in capsys.readouterr().out


def test_advisory_with_nothing_below_the_gate(tmp_path, capsys):
    report = {"Diff": {"Added": {}}}
    path = tmp_path / "report.json"
    path.write_text(json.dumps(report), encoding="utf-8")
    assert gate.main([str(path), "--advisory", "medium"]) == 0
    assert "[advisory] no new capability at medium" in capsys.readouterr().out
