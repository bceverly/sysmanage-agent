# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""A macOS job never holds back or blocks a release (2026-12-24).

GitHub's hosted macOS pool runs dry.  A job waiting for a runner is QUEUED,
not failed, so the runner-check retry chain never fired, and the release
(which needed the macOS jobs) waited for up to a day; a failed macOS job
stopped it outright.  The same held for the macOS test legs of ci.yml, whose
push run on main the release reuses.  Now:

* the release does not need any macOS job; it waits a bounded time for the
  macOS package and the Intel macOS wheels, and ships what settled;
* attach-macos-late attaches what finished later, unless the macOS tests
  failed in CI;
* ci.yml's reuse job (release only) judges the push run on main without its
  macOS legs and reports their state as the `macos` output.

Same file in sysmanage and sysmanage-agent.
"""

import importlib.util
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = ROOT / ".github" / "workflows"
SERVER = (ROOT / "backend").is_dir()
ATTEMPTS = (
    ["build-macos-pkg", "build-macos-pkg-retry1", "build-macos-pkg-retry2"]
    if SERVER
    else ["build-macos", "build-macos-retry1", "build-macos-retry2"]
)
PKG_ARTIFACT = "sysmanage-macos-pkg" if SERVER else "sysmanage-agent-macos-pkg"
PKG_JOB = "Build macOS Package" if SERVER else "Build macOS .pkg Package"
# The same package built, signed and notarized on Linux (installer/macos-linux).
LINUX_JOB = "build-macos-pkg-linux" if SERVER else "build-macos-linux"
WHEELS = "build-macos-x86_64-wheels"

_SPEC = importlib.util.spec_from_file_location(
    "release_macos", ROOT / "scripts" / "release_macos.py"
)
rm = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(rm)


def _load(name):
    return yaml.safe_load((WORKFLOWS / name).read_text(encoding="utf-8"))


def _jobs():
    return _load("build-and-release.yml")["jobs"]


def _needs(job):
    needs = job.get("needs") or []
    return [needs] if isinstance(needs, str) else list(needs)


def _step(job, name):
    return next(s for s in job["steps"] if s.get("name") == name)


def _names(job):
    return [s.get("name") for s in job["steps"]]


# ------------------------------------------------------------ the workflow


def test_the_release_needs_no_macos_job():
    """No job on a macOS RUNNER: those wait for a runner for up to a day.
    The Linux-built package (LINUX_JOB, ubuntu, optional) is waited for; it
    is never in the `if`."""
    jobs = _jobs()
    release = jobs["release"]
    on_mac = [n for n in _needs(release) if "macos" in str(jobs[n].get("runs-on", ""))]
    assert not on_mac
    assert "macos" not in str(release["if"])
    linux = jobs[LINUX_JOB]
    assert "ubuntu" in str(linux["runs-on"]) and linux["continue-on-error"] is True
    assert LINUX_JOB in _needs(release)
    assert linux["name"] == f"{PKG_JOB} on Linux (fallback)"


def test_the_linux_built_package_ships_only_when_no_mac_package_settled():
    """A Mac-built package always wins; the Linux one ships only in its
    absence and never when the macOS tests failed, and its artifact is never
    published under its own name."""
    jobs = _jobs()
    linux = jobs[LINUX_JOB]
    upload = next(s for s in linux["steps"] if "upload-artifact" in s.get("uses", ""))
    linux_artifact = upload["with"]["name"]
    assert linux_artifact == f"{PKG_ARTIFACT}-linux"
    assert linux["environment"] == "release"
    build = "\n".join(s.get("run", "") for s in linux["steps"])
    assert "installer/macos-linux/build-pkg.sh" in build and "--notarize" in build
    run = _step(jobs["release"], "Leave out the macOS builds that had not settled")[
        "run"
    ]
    ship = run.index(f"mv artifacts/{linux_artifact} artifacts/{PKG_ARTIFACT}")
    assert run.index(f"rm -rf artifacts/{PKG_ARTIFACT}\n") < ship
    guard = run[:ship]
    assert f"[ ! -d artifacts/{PKG_ARTIFACT} ]" in guard
    assert '[ "$MACOS_TESTS" != failed ]' in guard
    assert run.rstrip().count(f"rm -rf artifacts/{linux_artifact}") == 1
    assert run.index(f"rm -rf artifacts/{linux_artifact}") > ship
    legs = _step(jobs["release"], "List what is not in this release")["run"]
    assert f'"{PKG_JOB} on Linux (fallback)"' in legs


def test_one_macos_package_build_behind_a_toggle():
    """ROADMAP 28.38, "One macOS package build": the repository variable
    MACOS_PKG_BUILDER=linux turns the Mac build and its retry chain off and
    the release ships the Linux-built package, said so in its notes.  The
    server has no such switch yet: its Mac job also builds sysmanage-nginx
    for macOS and signs the Full Disk Access profile."""
    if SERVER:
        pytest.skip("the server's Mac job makes more than the package")
    jobs = _jobs()
    assert jobs[ATTEMPTS[0]]["if"] == "${{ vars.MACOS_PKG_BUILDER != 'linux' }}"
    # The retries run only after a failed or canceled first attempt, so a
    # skipped first attempt skips the whole chain.
    for retry in ATTEMPTS[1:]:
        check = jobs[_needs(jobs[retry])[0]]
        assert "result == 'failure'" in check["if"]
    step = _step(jobs["release"], "Leave out the macOS builds that had not settled")
    assert step["env"]["PKG_BUILDER"] == "${{ vars.MACOS_PKG_BUILDER }}"
    assert '[ "$PKG_BUILDER" = linux ]' in step["run"]
    assert "the one macOS package build" in step["run"]


def test_the_macos_package_is_not_a_required_artifact():
    run = _step(_jobs()["release"], "Check every required package is here")["run"]
    assert PKG_ARTIFACT not in run


def test_the_release_waits_a_bounded_time_before_the_download():
    release = _jobs()["release"]
    names = _names(release)
    wait = _step(release, "Wait a bounded time for the macOS builds")
    assert names.index(wait["name"]) < names.index("Download all artifacts")
    # 40 minutes in the release; release-late (the same steps) does not wait.
    assert wait["env"]["MAC_WAIT_MINUTES"] == (
        "${{ github.job == 'release-late' && '0' || '40' }}"
    )
    assert wait["env"]["GH_TOKEN"] == "${{ github.token }}"
    assert wait["env"]["MACOS_TESTS"] == "${{ needs.ci.outputs.macos }}"
    assert "scripts/release_macos.py wait-builds" in wait["run"]
    assert f'--pkg-job "{PKG_JOB}"' in wait["run"]
    assert "--skip-pkg" in wait["run"]
    assert release["permissions"]["actions"] == "read"
    # Only what the wait saw settled ships.
    prune = _step(release, "Leave out the macOS builds that had not settled")
    assert names.index("Download all artifacts") < names.index(prune["name"])
    assert names.index(prune["name"]) < names.index("List what is not in this release")
    assert f"rm -rf artifacts/{PKG_ARTIFACT}" in prune["run"]
    assert "rm -rf artifacts/macos-x86_64-wheels" in prune["run"]
    assert "steps.macwait.outputs.include_pkg" in prune["env"]["INCLUDE_PKG"]


def test_the_notes_say_when_the_macos_package_is_missing():
    release = _jobs()["release"]
    legs = _step(release, "List what is not in this release")["run"]
    assert f'legs.append(("{PKG_ARTIFACT}",' in legs
    assert f'"{PKG_JOB} (attempt 3)"' in legs
    notes = next(
        s
        for s in release["steps"]
        if "macos-signing.md" in s.get("run", "")
        and ">> release_notes.md" in s.get("run", "")
    )
    assert "scripts/release_macos.py notes-block" in notes["run"]
    assert "MACOS_TESTS" in notes["env"]


def test_attach_macos_late_attaches_what_finished_later():
    jobs = _jobs()
    late = jobs["attach-macos-late"]
    assert _needs(late) == ["release", *ATTEMPTS, WHEELS]
    cond = " ".join(str(late["if"]).split())
    assert cond.startswith("${{ !cancelled() && needs.release.result == 'success'")
    for attempt in ATTEMPTS:
        assert f"needs.{attempt}.result == 'success'" in cond
    assert "harden-runner" in late["steps"][0]["uses"]
    assert late["environment"] == "release"
    runs = "\n".join(s.get("run", "") for s in late["steps"])
    assert "scripts/release_macos.py ci-status" in runs
    assert "gh release view" in runs and "--json assets" in runs
    assert '[ "$MACOS_TESTS" = failed ]' in runs
    assert "gh release upload" in runs and "--clobber" in runs
    assert "gh release edit" in runs and "--notes-file" in runs
    assert "scripts/release_macos.py swap-notes" in runs
    uses = [s.get("uses", "") for s in late["steps"]]
    assert any("attest-build-provenance" in u for u in uses)
    downloads = [
        s["with"]["name"]
        for s in late["steps"]
        if "download-artifact" in s.get("uses", "")
    ]
    assert downloads == [PKG_ARTIFACT, "macos-x86_64-wheels"]
    r2 = _step(late, "Publish the macOS package to Cloudflare R2")
    assert r2["env"]["AWS_ACCESS_KEY_ID"] == "${{ secrets.R2_ACCESS_KEY_ID }}"
    assert ("server/macos/$VERSION" if SERVER else "agent/mac/packages/$VERSION") in r2[
        "run"
    ]
    if not SERVER:
        assert "agent/mac/latest.txt" in r2["run"]
        purge = _step(late, "Purge the CDN cache for agent/mac/latest.txt")
        assert "purge_cache" in purge["run"]


def test_the_homebrew_cask_waits_for_the_macos_package():
    homebrew = _jobs()["homebrew-tap"]
    if SERVER:
        assert "attach-macos-late" in _needs(homebrew)
        assert "needs.attach-macos-late.outputs.available == 'true'" in homebrew["if"]


def test_the_agent_writes_mac_latest_only_with_a_package():
    if SERVER:
        pytest.skip("the server publishes no latest.txt")
    text = (WORKFLOWS / "build-and-release.yml").read_text(encoding="utf-8")
    assert 'channels="windows alpine freebsd openbsd netbsd"' in text
    assert 'compgen -G "$GITHUB_WORKSPACE/release-files/*macos*.pkg"' in text


def test_ci_reports_the_macos_tests_and_does_not_wait_for_them():
    ci = _load("ci.yml")
    on = ci.get("on", ci.get(True))
    outputs = on["workflow_call"]["outputs"]
    assert outputs["macos"]["value"] == "${{ jobs.reuse.outputs.macos }}"
    reuse = ci["jobs"]["reuse"]
    assert reuse["outputs"]["macos"] == "${{ steps.find.outputs.macos }}"
    run = next(s["run"] for s in reuse["steps"] if "run" in s)
    assert "scripts/release_macos.py reuse" in run
    # The required summary check keeps waiting for every job (its semantics
    # are a separate decision).
    assert "os-test-backend" in ci["jobs"]["all-passed"]["needs"]


# ------------------------------------------------------------ the script


def _job(name, status="completed", conclusion="success", started=True):
    steps = [{"status": "completed"}] if started else []
    return {"name": name, "status": status, "conclusion": conclusion, "steps": steps}


LINUX = _job("Backend Tests (Python 3.12)")
MAC = "Backend Tests (macos-latest)"


@pytest.mark.parametrize(
    "leg, state",
    [
        (_job(MAC), "ok"),
        (_job(MAC, conclusion="failure"), "failed"),
        (_job(MAC, conclusion="timed_out"), "failed"),
        (_job(MAC, conclusion="failure", started=False), "no-runner"),
        (_job(MAC, conclusion="cancelled", started=False), "no-runner"),
        (_job(MAC, status="queued", conclusion=None, started=False), "no-runner"),
        (_job(MAC, status="in_progress", conclusion=None), "unfinished"),
        (_job(MAC, conclusion="cancelled"), "unfinished"),
    ],
)
def test_macos_status(leg, state):
    assert rm.macos_status([LINUX, leg]) == state


def test_macos_status_failed_wins_and_none_is_not_run():
    queued = _job(MAC, status="queued", conclusion=None, started=False)
    failed = _job("Frontend Tests (macos-latest)", conclusion="failure")
    assert rm.macos_status([queued, failed]) == "failed"
    assert rm.macos_status([LINUX]) == "not-run"
    assert rm.macos_status([_job(MAC, conclusion="skipped")]) == "not-run"


def test_a_queued_step_is_not_a_started_one():
    leg = _job(MAC, status="queued", conclusion=None)
    leg["steps"] = [{"status": "queued"}]
    assert rm.leg_state(leg) == "no-runner"


def test_push_run_state_ignores_the_macos_legs():
    summary = _job("All CI checks passed", status="queued", conclusion=None)
    queued = _job(MAC, status="queued", conclusion=None, started=False)
    perf = _job("Performance Regression Analysis", status="queued", conclusion=None)
    assert rm.push_run_state([LINUX, queued, summary, perf]) == ("passed", "no-runner")
    failed_mac = _job(MAC, conclusion="failure")
    assert rm.push_run_state([LINUX, failed_mac]) == ("passed", "failed")
    # Once macOS passed, the jobs that hang off it are required again.
    perf_failed = _job("Performance Regression Analysis", conclusion="failure")
    assert rm.push_run_state([LINUX, _job(MAC), perf_failed]) == ("failed", "ok")


def test_push_run_state_waits_for_and_fails_on_other_jobs():
    running = _job("Backend Linting", status="in_progress", conclusion=None)
    assert rm.push_run_state([LINUX, running]) == ("pending", "not-run")
    lint = _job("Backend Linting", conclusion="failure")
    assert rm.push_run_state([LINUX, lint])[0] == "failed"
    assert rm.not_passed([LINUX, lint], "not-run") == ["Backend Linting (failure)"]
    assert rm.push_run_state([])[0] == "pending"


def test_builds_settled():
    prefix = f"{WHEELS} / "
    first = _job(PKG_JOB, conclusion="failure", started=False)
    check = _job(f"{PKG_JOB} runner check 1")
    retry = _job(f"{PKG_JOB} (attempt 2)")
    wheels = _job(f"{prefix}Intel macOS wheels", status="in_progress", conclusion=None)
    got = rm.builds_settled([first, check, retry, wheels], PKG_JOB, prefix)
    assert got == {"pkg": "success", "wheels": "waiting"}
    skipped = [
        _job(PKG_JOB, conclusion="skipped", started=False),
        _job(f"{PKG_JOB} runner check 1", conclusion="skipped", started=False),
        _job(f"{PKG_JOB} (attempt 2)", conclusion="skipped", started=False),
    ]
    assert rm.builds_settled(skipped, PKG_JOB, prefix) == {
        "pkg": "failed",
        "wheels": "failed",
    }
    pending = [
        first,
        _job(f"{PKG_JOB} runner check 1", status="in_progress", conclusion=None),
    ]
    assert rm.builds_settled(pending, PKG_JOB, prefix)["pkg"] == "waiting"


def test_notes_block_and_swap():
    block = rm.notes_block("### macOS package\n", "no-runner")
    assert block.startswith(rm.BEGIN) and block.rstrip().endswith(rm.END)
    assert "no macOS runner was free" in block
    assert "macOS tests" not in rm.notes_block("body", "ok")
    notes = (
        "intro\n\n## Not in this release\n\n- macOS server package -- queued\n"
        f"- other -- failed\n\n{rm.notes_block('pending', 'ok')}\nafter\n"
    )
    swapped = rm.swap_notes(
        notes, rm.notes_block("signed", "ok"), ["- macOS server package"]
    )
    assert "pending" not in swapped and "signed" in swapped
    assert "- macOS server package" not in swapped and "- other -- failed" in swapped
    assert swapped.endswith("after\n")
    assert rm.swap_notes("plain\n", "B\n") == "plain\n\nB\n"
    assert rm.swap_notes("a\n- x\n", None, ["- x"]) == "a\n"


def _args(**kw):
    return SimpleNamespace(**kw)


def test_wait_builds_outputs_what_may_ship(monkeypatch, tmp_path):
    out = tmp_path / "out"
    monkeypatch.setenv("REPO", "o/r")
    monkeypatch.setenv("GITHUB_OUTPUT", str(out))
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(tmp_path / "summary"))
    jobs = [_job(PKG_JOB), _job(f"{WHEELS} / Intel macOS wheels", conclusion="failure")]
    monkeypatch.setattr(rm, "_jobs", lambda path: jobs)
    args = _args(
        run_id="1",
        run_attempt="1",
        pkg_job=PKG_JOB,
        wheels_prefix=f"{WHEELS} / ",
        minutes=5,
        skip_pkg=False,
    )
    assert rm.cmd_wait_builds(args, sleep=lambda s: None) == 0
    assert out.read_text() == "include_pkg=true\ninclude_wheels=false\n"
    # Out of time: nothing unsettled ships.
    out.write_text("")
    jobs[:] = [_job(PKG_JOB, status="queued", conclusion=None, started=False)]
    args.minutes = 0
    rm.cmd_wait_builds(args, sleep=lambda s: None)
    assert out.read_text() == "include_pkg=false\ninclude_wheels=false\n"
    assert "Stopped waiting" in (tmp_path / "summary").read_text()


def test_reuse_skips_the_suites_when_only_macos_is_missing(monkeypatch, tmp_path):
    out = tmp_path / "out"
    monkeypatch.setenv("REPO", "o/r")
    monkeypatch.setenv("GITHUB_OUTPUT", str(out))
    run = {"id": 7, "status": "completed", "html_url": "u"}
    monkeypatch.setattr(rm, "find_push_run", lambda repo, sha: run)
    monkeypatch.setattr(rm, "_get", lambda path: run)
    jobs = [
        LINUX,
        _job(MAC, conclusion="failure"),
        _job("All CI checks passed", conclusion="failure"),
    ]
    monkeypatch.setattr(rm, "push_run_jobs", lambda repo, r: jobs)
    args = _args(sha="abc", wait_minutes=1, no_run_minutes=0)
    assert rm.cmd_reuse(args, sleep=lambda s: None) == 0
    assert out.read_text() == "tested=true\nmacos=failed\n"
    out.write_text("")
    jobs[0] = _job("Backend Tests (Python 3.12)", conclusion="failure")
    rm.cmd_reuse(args, sleep=lambda s: None)
    assert out.read_text() == "tested=false\nmacos=failed\n"
    out.write_text("")
    monkeypatch.setattr(rm, "find_push_run", lambda repo, sha: None)
    rm.cmd_reuse(args, sleep=lambda s: None)
    assert out.read_text() == "tested=false\nmacos=not-run\n"
