# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""A missing processor never holds back a release (build-targets.yaml).

The same file in sysmanage and sysmanage-agent.  On 2026-12-15 server
v3.16.1.3 and agent v3.16.1.4 published nothing but Launchpad: optional legs
(emulated or cross-built processors) failed, and the release job's implicit
success() -- or !failure(), which looks at every job above it -- skipped the
release and every channel after it.  So build-and-release.yml keeps two kinds
of job apart:

* OPTIONAL: an emulated / cross-built / tier-2 processor.  The job carries
  `continue-on-error: true` and holds only optional legs (a matrix that mixed
  required and optional legs reported the optional legs' failure as its own).
  A reusable-workflow call cannot carry continue-on-error; the optional ones
  are listed in OPTIONAL_CALLS.
* REQUIRED: everything else.  The release job's `if` names exactly its
  required needs, each `== 'success'`, behind !cancelled(); every job below
  an optional one says what it waits for instead of the implicit success().
"""

import re
from pathlib import Path

import yaml

WORKFLOW = (
    Path(__file__).resolve().parents[1]
    / ".github"
    / "workflows"
    / "build-and-release.yml"
)
# Reusable-workflow calls that are optional (they cannot say continue-on-error).
# build-macos-x86_64-wheels: without them the Intel Mac media lists the four
# projects in MISSING.txt, as before; a macOS runner outage must not hold back
# the release.
OPTIONAL_CALLS = {"build-riscv64-wheels", "build-macos-x86_64-wheels"}
STATUS = ("!cancelled()", "always()")


def _jobs():
    return yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))["jobs"]


def _needs(job):
    needs = job.get("needs") or []
    return [needs] if isinstance(needs, str) else list(needs)


def _if(job) -> str:
    return " ".join(str(job.get("if", "")).split())


def _ancestors(jobs, job_id):
    seen, todo = set(), list(_needs(jobs[job_id]))
    while todo:
        name = todo.pop()
        if name not in seen:
            seen.add(name)
            todo.extend(_needs(jobs[name]))
    return seen


def _optional(jobs):
    return {
        jid for jid, job in jobs.items() if job.get("continue-on-error") is True
    } | (OPTIONAL_CALLS & set(jobs))


def _successes(condition: str) -> set:
    return set(re.findall(r"needs\.([\w-]+)\.result == 'success'", condition))


def test_no_job_mixes_required_and_optional_legs():
    """A job is wholly optional (continue-on-error: true) or wholly required:
    a per-leg `continue-on-error: ${{ matrix.optional }}` leaves the job's
    result failed (or cancelled) when an optional leg is, and everything
    that needs the job is skipped with it."""
    mixed = sorted(
        jid
        for jid, job in _jobs().items()
        if "continue-on-error" in job and job["continue-on-error"] is not True
    )
    assert not mixed, f"jobs with a per-leg continue-on-error: {mixed}"


def test_the_release_if_names_exactly_its_required_needs():
    jobs = _jobs()
    release = jobs["release"]
    optional = _optional(jobs)
    required = set(_needs(release)) - optional
    condition = _if(release)
    assert condition.startswith("${{ !cancelled()"), condition
    assert _successes(condition) == required
    for name in optional:
        assert f"needs.{name}." not in condition, name
    # The gates are among them.
    assert {"i18n-gate", "ci", "pq-native-arch"} <= required


def _optional_packages(jobs):
    return {
        jid
        for jid in _optional(jobs)
        if jid.startswith("build-") and jid not in OPTIONAL_CALLS
    }


def test_the_late_pass_waits_for_every_optional_package():
    """release-late (the release's steps run again) waits for every optional
    package, so their artifacts are published when they exist; never
    required (2026-12-30, ROADMAP 28.39)."""
    jobs = _jobs()
    packages = _optional_packages(jobs)
    assert packages, "no optional package jobs found"
    late_needs = set(_needs(jobs["release-late"]))
    assert packages <= late_needs, packages - late_needs
    assert set(_needs(jobs["release"])) <= late_needs


def test_the_release_does_not_wait_for_the_slow_optional_packages():
    """The first pass publishes what the required jobs built; only the
    Linux-built macOS fallback (a quick job) is still waited for."""
    jobs = _jobs()
    waited = _optional_packages(jobs) & set(_needs(jobs["release"]))
    assert all("macos" in jid for jid in waited), waited


def test_both_release_passes_run_the_same_steps():
    jobs = _jobs()
    assert jobs["release-late"]["steps"] == jobs["release"]["steps"]
    assert "release" in _needs(jobs["release-late"])
    assert _if(jobs["release-late"]) == (
        "${{ !cancelled() && needs.release.result == 'success' }}"
    )
    text = WORKFLOW.read_text(encoding="utf-8")
    assert "steps: &release-steps" in text and "steps: *release-steps" in text


def test_nothing_below_an_optional_job_uses_the_implicit_success():
    """The implicit success() (and !failure()) look at EVERY job above, so a
    job below an optional one must say what it waits for -- and never that
    an optional job succeeded."""
    jobs = _jobs()
    optional = _optional(jobs)
    for jid, job in jobs.items():
        above = _ancestors(jobs, jid) & optional
        if not above:
            continue
        condition = _if(job)
        assert any(s in condition for s in STATUS), (jid, condition)
        assert "failure()" not in condition, (jid, condition)
        assert not _successes(condition) & optional, (jid, condition)


def test_every_publish_job_needs_a_successful_release():
    jobs = _jobs()
    below = [jid for jid, job in jobs.items() if "release" in _needs(job)]
    assert below, "no job publishes after the release"
    for jid in below:
        condition = _if(jobs[jid])
        assert "needs.release.result == 'success'" in condition, (jid, condition)


def test_the_release_names_what_is_missing():
    text = WORKFLOW.read_text(encoding="utf-8")
    release = text.split("\n  release:\n", 1)[1]
    assert "- name: List what is not in this release" in release
    assert "## Not in this release" in release
    assert "GITHUB_STEP_SUMMARY" in release
    assert "- name: Check every required package is here" in release
    assert "- name: Check every BSD processor shipped" in release
    assert "cat not-in-release.md >> release_notes.md" in release or (
        "not-in-release.md; } >> release_notes.md" in release
    )


def test_the_late_pass_sends_only_new_or_changed_files():
    """The first pass creates the release with action-gh-release; the late
    pass must not re-send every asset with overwrite on (one unconfirmed
    delete failed sysmanage v3.16.1.71 and the agent v3.16.1.73 on
    2026-12-30), so it uploads through scripts/release-upload-changed.sh,
    which skips byte-identical files and proves each upload by digest."""
    steps = _jobs()["release"]["steps"]
    gh_release = [s for s in steps if "action-gh-release" in str(s.get("uses", ""))]
    assert gh_release and all(
        s.get("if") == "github.job == 'release'" for s in gh_release
    ), gh_release
    late = [s for s in steps if "release-upload-changed.sh" in str(s.get("run", ""))]
    assert len(late) == 1 and late[0].get("if") == "github.job == 'release-late'"
    script = WORKFLOW.parents[2] / "scripts" / "release-upload-changed.sh"
    assert script.is_file()
