#!/usr/bin/env python3
# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""A macOS runner shortage never holds back a release (2026-12-24).

WHY
---
GitHub's hosted macOS pool runs dry.  A job waiting for a runner is QUEUED,
not failed, so it can hold a release for up to a day, and a macOS job that
failed stopped the release outright.  This script is the release's side of
"macOS is waited for, but never required":

reuse
    ci.yml's reuse job (only when build-and-release.yml calls it).  Waits for
    the ci.yml push run on main for this commit and says the suites need not
    run again when every job passed EXCEPT the macOS test legs (and what
    hangs off them).  The macOS legs are neither waited for nor required:
    their state is reported as the "macos" output.
ci-status
    The macOS legs' state in that push run, read once (attach-macos-late
    reads it again before it attaches a package built after the release).
wait-builds
    The release job's bounded wait (default 40 minutes) for this run's macOS
    package attempts and the Intel macOS wheels, so artifacts that finish in
    time ship in the release and the rest is attached later.
late-check
    A macOS package that shipped while its macOS tests were still running,
    and whose tests then failed (Bryan, 2026-12-27): the failed jobs of the
    push run are rerun ONCE (the release notes record it), and when the
    rerun fails too the package is deleted from the release and the notes
    say so (the caller deletes the R2 copy: action=remove).  Run by
    macos-late-tests.yml whenever ci.yml's push run on main completes, and
    by attach-macos-late.

The macOS test state is one of:
    ok         every macOS leg passed (or was skipped among passing ones)
    failed     a macOS leg ran and failed: the macOS package is NOT shipped
    no-runner  a macOS leg never got a runner (no step started: queued, or
               failed/canceled before any step ran)
    unfinished a macOS leg got a runner but has not finished, or was canceled
    not-run    no push run on main for this commit, or it has no macOS leg

Only "failed" keeps the macOS package out.  In every other case the package
job itself built (and signed) the package on macOS hardware, so it ships, and
the release notes say the macOS tests did not finish on that commit.

Environment: GH_TOKEN, REPO (owner/name), GITHUB_API_URL (optional),
GITHUB_OUTPUT and GITHUB_STEP_SUMMARY (optional, written when set).
Same file in sysmanage and sysmanage-agent.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request

SUMMARY_JOB = "All CI checks passed"
# Jobs that need a macOS leg as well as the Windows one.  They are required
# only when the macOS legs passed; otherwise they wait or skip because of
# macOS and are left out like the legs themselves.
MAC_DEPENDENT = ("Performance Regression Analysis",)
RUNNING = ("queued", "waiting", "pending", "requested", "in_progress")
PASSING = ("success", "skipped", "neutral")


def is_mac_leg(job: dict) -> bool:
    """A ci.yml job that runs on macOS (its matrix name says macos)."""
    return "macos" in job.get("name", "").lower() and job.get("name") != SUMMARY_JOB


def _started(job: dict) -> bool:
    """A step left "queued": the job got a runner.  Zero started steps is
    how the runner-check jobs tell "never got a runner" too."""
    return any(step.get("status") != "queued" for step in job.get("steps") or [])


def leg_state(job: dict) -> str:
    """One macOS leg: ok, failed, no-runner or unfinished."""
    status, conclusion = job.get("status"), job.get("conclusion")
    if status != "completed":
        return "unfinished" if _started(job) else "no-runner"
    if conclusion in PASSING:
        return "ok"
    if not _started(job):
        return "no-runner"
    if conclusion in ("failure", "timed_out"):
        return "failed"
    return "unfinished"


def macos_status(jobs: list[dict]) -> str:
    """The macOS test legs of a ci.yml run, as one word (see the module doc)."""
    legs = [job for job in jobs if is_mac_leg(job)]
    if not legs or all(job.get("conclusion") == "skipped" for job in legs):
        return "not-run"
    bad = [state for state in map(leg_state, legs) if state != "ok"]
    if not bad:
        return "ok"
    if "failed" in bad:
        return "failed"
    return "no-runner" if set(bad) == {"no-runner"} else "unfinished"


def required_jobs(jobs: list[dict], macos: str) -> list[dict]:
    """The jobs a release needs to have passed: all but the macOS legs, the
    summary job (it waits for them) and, unless macOS passed, the jobs that
    hang off a macOS leg."""
    keep = []
    for job in jobs:
        name = job.get("name", "")
        if is_mac_leg(job) or name == SUMMARY_JOB:
            continue
        if name in MAC_DEPENDENT and macos != "ok":
            continue
        keep.append(job)
    return keep


def push_run_state(jobs: list[dict]) -> tuple[str, str]:
    """(state, macos) of a ci.yml push run: state is pending, passed or
    failed, judged on the required jobs only."""
    macos = macos_status(jobs)
    required = required_jobs(jobs, macos)
    if not required or any(j.get("status") != "completed" for j in required):
        return "pending", macos
    if all(j.get("conclusion") in PASSING for j in required):
        return "passed", macos
    return "failed", macos


def not_passed(jobs: list[dict], macos: str) -> list[str]:
    """Names and conclusions of required jobs that did not pass."""
    return [
        f"{j.get('name')} ({j.get('conclusion') or j.get('status')})"
        for j in required_jobs(jobs, macos)
        if j.get("status") == "completed" and j.get("conclusion") not in PASSING
    ]


def builds_settled(jobs: list[dict], pkg_job: str, wheels_prefix: str) -> dict:
    """The macOS builds of this release run: {"pkg": success | failed |
    waiting, "wheels": success | failed | waiting}.

    The package succeeded when an attempt ("<pkg_job>" or "<pkg_job>
    (attempt N)") did; it failed when every job of its chain (attempts and
    runner checks) has concluded or been skipped without one succeeding.  An
    attempt skipped because a job it needs failed is concluded too.  The
    wheels (every job of the called workflow, "<wheels_prefix>...") are
    settled when all of them have concluded; none at all (not a tag run)
    counts as failed, as there is nothing to wait for.
    """
    chain = [j for j in jobs if j.get("name", "").startswith(pkg_job)]
    attempts = [
        j
        for j in chain
        if j.get("name") == pkg_job
        or j.get("name", "").startswith(f"{pkg_job} (attempt ")
    ]
    wheels = [j for j in jobs if j.get("name", "").startswith(wheels_prefix)]
    return {
        "pkg": _chain_result(attempts, chain, early=True),
        "wheels": _chain_result(wheels, wheels, early=False),
    }


def _chain_result(makers: list[dict], chain: list[dict], early: bool) -> str:
    """success / failed / waiting for jobs `makers` among `chain`; with
    early, one maker's success is enough before the rest of the chain ends."""
    done = all(j.get("status") == "completed" for j in chain)
    made = any(j.get("conclusion") == "success" for j in makers)
    if made and (early or done):
        return "success"
    return "failed" if done else "waiting"


# ---------------------------------------------------------------- GitHub API


def _request(path: str, method: str = "GET", data=None, token: str | None = None):
    """One GitHub REST call; the decoded JSON body, or {} when there is none."""
    api = os.environ.get("GITHUB_API_URL", "https://api.github.com")
    req = urllib.request.Request(
        f"{api}/{path}",
        method=method,
        data=None if data is None else json.dumps(data).encode(),
        headers={
            "Authorization": f"Bearer {token or os.environ['GH_TOKEN']}",
            "Accept": "application/vnd.github+json",
            "Content-Type": "application/json",
        },
    )
    if not api.startswith("https://"):
        raise ValueError(f"GITHUB_API_URL is not https: {api}")
    # nosemgrep: dynamic-urllib-use-detected -- https only, the runner's GitHub API
    with urllib.request.urlopen(req, timeout=30) as resp:  # nosec B310 -- https only
        body = resp.read()
    return json.loads(body) if body else {}


def _get(path: str) -> dict:
    return _request(path)


def _jobs(path: str) -> list[dict]:
    out: list[dict] = []
    for page in range(1, 20):
        jobs = _get(f"{path}{'&' if '?' in path else '?'}per_page=100&page={page}").get(
            "jobs", []
        )
        out.extend(jobs)
        if len(jobs) < 100:
            break
    return out


def find_push_run(repo: str, sha: str):
    """The newest ci.yml push run on main for sha, or None."""
    runs = _get(
        f"repos/{repo}/actions/workflows/ci.yml/runs?event=push&branch=main"
        f"&head_sha={sha}&per_page=20"
    ).get("workflow_runs", [])
    return max(runs, key=lambda r: r.get("created_at", ""), default=None)


def push_run_jobs(repo: str, run: dict) -> list[dict]:
    return _jobs(f"repos/{repo}/actions/runs/{run['id']}/jobs?filter=latest")


def _output(**values: str) -> None:
    for key, value in values.items():
        print(f"{key}={value}")
    path = os.environ.get("GITHUB_OUTPUT")
    if path:
        with open(path, "a", encoding="utf-8") as fh:
            for key, value in values.items():
                fh.write(f"{key}={value}\n")


def _summary(text: str) -> None:
    path = os.environ.get("GITHUB_STEP_SUMMARY")
    if path:
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(text + "\n")


# ---------------------------------------------------------------- commands


def _poll(
    read, minutes: float, interval: float, clock=time.monotonic, sleep=time.sleep
):
    """Call read() until it returns a non-None value or time is up (then
    None).  An API error is logged and retried."""
    deadline = clock() + minutes * 60
    while True:
        try:
            value = read()
        except Exception as exc:  # pylint: disable=broad-exception-caught
            print(f"::warning::Could not read the GitHub API ({exc}); trying again.")
            value = None
        if value is not None:
            return value
        if clock() >= deadline:
            return None
        sleep(interval)


def cmd_reuse(args, sleep=time.sleep) -> int:
    """ci.yml's reuse job: tested=true when the push run passed apart from
    macOS; macos=<state> always."""
    repo, sha = os.environ["REPO"], args.sha
    found = _poll(
        lambda: find_push_run(repo, sha), args.no_run_minutes, 20, sleep=sleep
    )
    if found is None:
        print(f"::notice::No CI run on main for {sha}: running the pipeline here.")
        _output(tested="false", macos="not-run")
        return 0
    url = found.get("html_url", "")
    reads = {"passed": 0}

    def settled():
        run = _get(f"repos/{repo}/actions/runs/{found['id']}")
        jobs = push_run_jobs(repo, run)
        state, macos = push_run_state(jobs)
        print(
            f"CI on main for {sha}: {state} apart from macOS (macOS tests: {macos}) {url}"
        )
        if state == "passed" and run.get("status") != "completed":
            # A job whose needs just finished may not be listed yet: "passed"
            # must hold on two reads a poll apart while the run is going.
            reads["passed"] += 1
            if reads["passed"] < 2:
                return None
        elif state == "pending":
            reads["passed"] = 0
            return None
        return state, macos, jobs

    result = _poll(settled, args.wait_minutes, 60, sleep=sleep)
    if result is None:
        macos = _safe_macos(repo, found)
        print(
            f"::warning::CI on main for {sha} is still running after {args.wait_minutes:g}"
            f" minutes ({url}): running the pipeline here."
        )
        _output(tested="false", macos=macos)
        return 0
    state, macos, jobs = result
    if state == "passed":
        print(
            f"::notice::CI already passed on main for {sha} apart from macOS ({url})."
        )
        _output(tested="true", macos=macos)
    else:
        bad = "; ".join(not_passed(jobs, macos))
        print(
            f"::warning::CI on main for {sha} failed ({bad}) ({url}): running it here."
        )
        _output(tested="false", macos=macos)
    if macos != "ok":
        print(
            f"::warning::macOS tests on main for {sha}: {macos} (never holds back a release)."
        )
    return 0


def _safe_macos(repo: str, run: dict) -> str:
    try:
        return macos_status(push_run_jobs(repo, run))
    except Exception as exc:  # pylint: disable=broad-exception-caught
        print(f"::warning::Could not read the macOS tests' state ({exc}).")
        return "not-run"


def cmd_ci_status(args) -> int:
    """The macOS legs' state in the push run, read once."""
    repo = os.environ["REPO"]
    run = _poll(lambda: find_push_run(repo, args.sha) or {}, 1, 15)
    macos = _safe_macos(repo, run) if run else "not-run"
    print(f"macOS tests on main for {args.sha}: {macos}")
    _output(macos=macos)
    return 0


def cmd_wait_builds(args, sleep=time.sleep) -> int:
    """The release job's bounded wait for the macOS package and wheels.
    include_pkg / include_wheels say what the release may ship: the files of
    anything not settled by then are deleted after the download, so a
    package that finished mid-download does not ship without its notes
    (attach-macos-late attaches it)."""
    repo = os.environ["REPO"]
    path = f"repos/{repo}/actions/runs/{args.run_id}/attempts/{args.run_attempt}/jobs"
    pkg_what = (
        "left out (its macOS tests failed)" if args.skip_pkg else f"'{args.pkg_job}'"
    )
    print(
        f"Waiting up to {args.minutes:g} minutes for the macOS package ({pkg_what})"
        " and the Intel macOS wheels."
    )
    last = {"builds": {"pkg": "waiting", "wheels": "waiting"}, "reads": 0}

    def settled():
        builds = builds_settled(_jobs(path), args.pkg_job, args.wheels_prefix)
        if args.skip_pkg:
            builds["pkg"] = "left out"
        last["builds"] = builds
        print(
            f"  macOS package: {builds['pkg']}; Intel macOS wheels: {builds['wheels']}"
        )
        if "waiting" in builds.values():
            last["reads"] = 0
            return None
        # A next attempt may not be listed yet: "failed" must hold twice.
        last["reads"] += 1
        if "failed" in builds.values() and last["reads"] < 2:
            return None
        return builds

    result = _poll(settled, args.minutes, 60, sleep=sleep)
    builds = result or last["builds"]
    include_pkg = builds["pkg"] == "success"
    include_wheels = builds["wheels"] == "success"
    if result is None:
        text = (
            f"Stopped waiting after {args.minutes:g} minutes (macOS package: {builds['pkg']};"
            f" Intel macOS wheels: {builds['wheels']}).  The release goes out without what"
            " has not finished; attach-macos-late attaches it when it does."
        )
        print(f"::warning::{text}")
    else:
        text = (
            f"The macOS builds settled: package {builds['pkg']}, Intel macOS wheels"
            f" {builds['wheels']}."
        )
        print(text)
    _output(
        include_pkg=str(include_pkg).lower(), include_wheels=str(include_wheels).lower()
    )
    _summary(f"### macOS builds\n\n{text}\n")
    return 0


BEGIN = "<!-- macos-package:begin -->"
END = "<!-- macos-package:end -->"
TESTS_NOTES = {
    "ok": "",
    "failed": "- **The macOS tests failed in CI on this commit, so the macOS package is"
    " not in this release.**",
    "no-runner": "- The macOS tests did not run on this commit: no macOS runner was free."
    " The package was built (and signed) on macOS, but not tested there.",
    "unfinished": "- The macOS tests had not finished on this commit when the package"
    " shipped.",
    "not-run": "- The macOS tests did not run on this commit (no CI run on main for it).",
}


def notes_block(body: str, tests: str) -> str:
    """The release notes' macOS paragraph, between markers attach-macos-late
    finds to replace it, with a line on the macOS tests unless they passed."""
    note = TESTS_NOTES.get(tests, f"- The macOS tests ended '{tests}' on this commit.")
    parts = [BEGIN, body.strip()]
    if note:
        parts.append(note)
    parts.append(END)
    return "\n\n".join(parts) + "\n"


def swap_notes(notes: str, block: str | None, drop_prefixes=()) -> str:
    """notes with its macOS paragraph replaced by block (appended when there
    is none; left alone when block is None), less the "Not in this release"
    lines that start with one of drop_prefixes."""
    if drop_prefixes:
        notes = "\n".join(
            line
            for line in notes.split("\n")
            if not any(line.startswith(prefix) for prefix in drop_prefixes)
        )
    if block is None:
        return notes
    start, end = notes.find(BEGIN), notes.find(END)
    if start != -1 and end > start:
        return notes[:start] + block.rstrip("\n") + notes[end + len(END) :]
    return notes.rstrip("\n") + "\n\n" + block


def cmd_notes_block(args) -> int:
    with open(args.body, encoding="utf-8") as fh:
        body = fh.read()
    sys.stdout.write(notes_block(body, args.tests))
    return 0


def cmd_swap_notes(args) -> int:
    with open(args.notes, encoding="utf-8") as fh:
        notes = fh.read()
    block = None
    if args.block:
        with open(args.block, encoding="utf-8") as fh:
            block = fh.read()
    with open(args.notes, "w", encoding="utf-8") as fh:
        fh.write(swap_notes(notes, block, args.drop_prefix or ()))
    return 0


# ------------------------------------------------- tests failing after a release

# The shipped macOS package files: the package, its checksums and its own
# provenance bundle.  The signed checksum lists (SHA512SUMS*.txt) stay: they
# cannot be re-signed here, and an entry for a deleted file harms no one.
SHIPPED_SUFFIXES = (
    "-macos.pkg",
    "-macos.pkg.sha256",
    "-macos.pkg.sha512",
    "-macos-provenance.sigstore.json",
)
RETRIED = "<!-- macos-tests-retried: run {run} -->"


def shipped_assets(assets: list[dict]) -> list[dict]:
    """The release assets that make up the shipped macOS package."""
    return [a for a in assets if a.get("name", "").endswith(SHIPPED_SUFFIXES)]


def late_action(macos: str, run_done: bool, shipped: bool, retried: bool) -> str:
    """What to do about a release's macOS package after its tests ran:

    none     nothing shipped, or the tests did not fail (passed, never got a
             runner, unfinished: only a failure removes a package)
    waiting  they failed, but the push run is still going (a rerun needs a
             finished run; its completion comes back here)
    retry    they failed for the first time: rerun them once
    remove   they failed again after the rerun: delete the package
    """
    if not shipped or macos != "failed":
        return "none"
    if not run_done:
        return "waiting"
    return "remove" if retried else "retry"


def removed_block(when: str) -> str:
    """The release notes' macOS paragraph once the package is gone."""
    body = (
        "### macOS package\n\n"
        f"- **The macOS package was removed from this release on {when}: its macOS"
        " tests failed in CI after it shipped, and failed again when they were run"
        " once more.** The previous release's macOS package is not affected; the"
        " next release brings a new one."
    )
    return f"{BEGIN}\n\n{body}\n\n{END}\n"


def mark_retried(notes: str, run_id) -> str:
    """notes with the (invisible) record that run_id's macOS tests were rerun."""
    mark = RETRIED.format(run=run_id)
    return notes if mark in notes else notes.rstrip("\n") + "\n\n" + mark + "\n"


def _tag_sha(repo: str, tag: str) -> str:
    ref = _get(f"repos/{repo}/git/ref/tags/{tag}")["object"]
    if ref.get("type") == "tag":  # annotated: the tag object names the commit
        ref = _get(f"repos/{repo}/git/tags/{ref['sha']}")["object"]
    return ref["sha"]


def find_release(repo: str, sha: str, tag: str | None = None):
    """The published release of commit sha (given tag, or among the newest
    ten), or None."""
    if tag:
        try:
            return _get(f"repos/{repo}/releases/tags/{tag}")
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                return None
            raise
    for release in _get(f"repos/{repo}/releases?per_page=10"):
        if release.get("draft"):
            continue
        if _tag_sha(repo, release["tag_name"]) == sha:
            return release
    return None


def _remove_package(repo: str, release: dict, shipped: list[dict]) -> None:
    for asset in shipped:
        _request(f"repos/{repo}/releases/assets/{asset['id']}", method="DELETE")
        print(f"deleted from release {release['tag_name']}: {asset['name']}")
    when = time.strftime("%Y-%m-%d", time.gmtime())
    notes = swap_notes(release.get("body") or "", removed_block(when))
    _request(f"repos/{repo}/releases/{release['id']}", "PATCH", {"body": notes})


def _rerun(repo: str, run: dict, release: dict) -> None:
    token = os.environ.get("RERUN_TOKEN") or None
    _request(
        f"repos/{repo}/actions/runs/{run['id']}/rerun-failed-jobs", "POST", {}, token
    )
    notes = mark_retried(release.get("body") or "", run["id"])
    _request(f"repos/{repo}/releases/{release['id']}", "PATCH", {"body": notes})


def cmd_late_check(args) -> int:
    """Retry once, then remove, a shipped macOS package whose tests failed."""
    repo, sha = os.environ["REPO"], args.sha
    release = find_release(repo, sha, args.tag)
    run = find_push_run(repo, sha)
    if release is None or run is None:
        print(f"No release or no CI push run on main for {sha}: nothing to check.")
        _output(action="none")
        return 0
    shipped = shipped_assets(release.get("assets") or [])
    macos = macos_status(push_run_jobs(repo, run))
    retried = RETRIED.format(run=run["id"]) in (release.get("body") or "")
    action = late_action(
        macos, run.get("status") == "completed", bool(shipped), retried
    )
    tag, url = release["tag_name"], run.get("html_url", "")
    print(
        f"{tag}: macOS package shipped: {bool(shipped)}; macOS tests: {macos};"
        f" retried: {retried}; action: {action} ({url})"
    )
    if action == "retry":
        _rerun(repo, run, release)
        print(
            f"::warning::The macOS tests failed after {tag} shipped its macOS package;"
            f" they are running once more ({url}).  If they fail again the package is"
            " removed from the release."
        )
    elif action == "remove":
        _remove_package(repo, release, shipped)
        print(
            f"::warning::The macOS tests failed again after the rerun: the macOS"
            f" package is removed from {tag} and the release notes say so ({url})."
        )
    _output(action=action, tag=tag, version=tag.removeprefix("v"))
    _summary(f"### macOS tests after the release\n\n{tag}: {macos}; {action}.\n")
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    sub = parser.add_subparsers(dest="cmd", required=True)
    reuse = sub.add_parser("reuse")
    reuse.add_argument("--sha", required=True)
    reuse.add_argument("--wait-minutes", type=float, default=120)
    reuse.add_argument("--no-run-minutes", type=float, default=5)
    status = sub.add_parser("ci-status")
    status.add_argument("--sha", required=True)
    wait = sub.add_parser("wait-builds")
    wait.add_argument("--run-id", required=True)
    wait.add_argument("--run-attempt", required=True)
    wait.add_argument("--pkg-job", required=True)
    wait.add_argument("--wheels-prefix", default="build-macos-x86_64-wheels / ")
    wait.add_argument("--minutes", type=float, default=40)
    wait.add_argument("--skip-pkg", action="store_true")
    block = sub.add_parser("notes-block")
    block.add_argument("--body", required=True)
    block.add_argument("--tests", default="not-run")
    late = sub.add_parser("late-check")
    late.add_argument("--sha", required=True)
    late.add_argument("--tag")
    swap = sub.add_parser("swap-notes")
    swap.add_argument("--notes", required=True)
    swap.add_argument("--block")
    swap.add_argument("--drop-prefix", action="append")
    args = parser.parse_args(argv)
    handler = {
        "reuse": cmd_reuse,
        "ci-status": cmd_ci_status,
        "wait-builds": cmd_wait_builds,
        "notes-block": cmd_notes_block,
        "swap-notes": cmd_swap_notes,
        "late-check": cmd_late_check,
    }
    return handler[args.cmd](args)


if __name__ == "__main__":
    sys.exit(main())
