# Copyright (c) 2024-2027 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Dependabot merges its own green minor/patch updates and asks for nothing else.

2026-12-29 (Bryan): mail only when something failed or needs a person.
dependabot-auto-merge.yml turns auto-merge on for minor and patch updates
only, dependabot-lock-refresh.yml remakes the hash-pinned locks on
Dependabot's pip pull requests (refusing any that touch more than dependency
files), and dependabot-watch.yml keeps one "Dependabot needs you" issue.
These tests hold the workflows to least privilege, the repository's own
action pins and Harden-Runner first, and test the scripts they run.  The
same file in sysmanage and sysmanage-agent (scripts/sync_cross_tooling.py).
"""

import importlib.util
import re
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = ROOT / ".github" / "workflows"
NEW = {
    "dependabot-auto-merge.yml",
    "dependabot-watch.yml",
    "dependabot-lock-refresh.yml",
}
# The only actions the new workflows may use: each already pinned elsewhere.
ALLOWED_ACTIONS = {
    "step-security/harden-runner",
    "actions/checkout",
    "actions/create-github-app-token",
    "actions/setup-python",
    "actions/upload-artifact",
    "actions/download-artifact",
}
# The most a job of each workflow may hold.
MAX_PERMISSIONS = {
    "dependabot-auto-merge.yml": {
        "contents": "write",
        "pull-requests": "write",
        "issues": "write",
    },
    "dependabot-watch.yml": {
        "contents": "read",
        "pull-requests": "read",
        "checks": "read",
        "issues": "write",
    },
    "dependabot-lock-refresh.yml": {"contents": "read", "pull-requests": "read"},
}
USES = re.compile(r"uses:\s*([^@\s]+)@([0-9a-f]{40}) # (\S+)")


def _load(name):
    spec = importlib.util.spec_from_file_location(
        f"{name}_under_test", ROOT / "scripts" / f"{name}.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


gate = _load("dependabot_gate")
refresh = _load("dependabot_refresh")


def _present():
    return sorted(n for n in NEW if (WORKFLOWS / n).is_file())


def _workflow(name):
    return yaml.safe_load((WORKFLOWS / name).read_text(encoding="utf-8"))


def _on(workflow):
    # PyYAML reads the key "on" as True.
    return workflow.get("on", workflow.get(True))


def _jobs(name):
    return _workflow(name)["jobs"]


def _run_text(name, job):
    return "\n".join(s.get("run", "") for s in _jobs(name)[job]["steps"])


def test_the_workflows_are_here():
    assert {"dependabot-auto-merge.yml", "dependabot-watch.yml"} <= set(_present())


# --- the workflows --------------------------------------------------------------


@pytest.mark.parametrize("name", sorted(NEW))
def test_least_privilege(name):
    if not (WORKFLOWS / name).is_file():
        pytest.skip(f"{name} is not in this repository")
    workflow = _workflow(name)
    assert workflow["permissions"] == {}, "workflow-level permissions must be {}"
    order = {"none": 0, "read": 1, "write": 2}
    for job_id, job in workflow["jobs"].items():
        granted = job.get("permissions")
        assert granted is not None, f"{name}:{job_id} must state its permissions"
        for scope, level in (granted or {}).items():
            most = MAX_PERMISSIONS[name].get(scope, "none")
            assert order[level] <= order[most], f"{name}:{job_id}: {scope}: {level}"


@pytest.mark.parametrize("name", sorted(NEW))
def test_never_pull_request_target(name):
    if not (WORKFLOWS / name).is_file():
        pytest.skip(f"{name} is not in this repository")
    assert "pull_request_target" not in _on(_workflow(name))


def _existing_pins():
    """{action: the pin the other workflows use most}."""
    seen = {}
    for path in WORKFLOWS.glob("*.yml"):
        if path.name in NEW:
            continue
        for action, sha, version in USES.findall(path.read_text(encoding="utf-8")):
            seen.setdefault(action, Counter())[(sha, version)] += 1
    return {action: counts.most_common(1)[0][0] for action, counts in seen.items()}


@pytest.mark.parametrize("name", sorted(NEW))
def test_only_known_actions_at_the_repositorys_pins(name):
    if not (WORKFLOWS / name).is_file():
        pytest.skip(f"{name} is not in this repository")
    text = (WORKFLOWS / name).read_text(encoding="utf-8")
    uses = re.findall(r"uses:\s*(\S+)", text)
    pinned = USES.findall(text)
    assert len(uses) == len(pinned), f"{name}: every action by full SHA + version"
    pins = _existing_pins()
    for action, sha, version in pinned:
        assert action in ALLOWED_ACTIONS, f"{name}: new action {action}"
        assert pins.get(action) == (
            sha,
            version,
        ), f"{name}: {action}@{sha} # {version}; the other workflows use {pins.get(action)}"


@pytest.mark.parametrize("name", sorted(NEW))
def test_harden_runner_comes_first(name):
    if not (WORKFLOWS / name).is_file():
        pytest.skip(f"{name} is not in this repository")
    for job_id, job in _jobs(name).items():
        first = job["steps"][0]
        assert first.get("uses", "").startswith("step-security/harden-runner@"), job_id
        assert first["with"]["egress-policy"] in ("audit", "block")
        assert "allowed-endpoints" in first["with"], job_id


@pytest.mark.parametrize("name", sorted(NEW))
def test_no_expression_inside_a_script(name):
    """Template injection: ${{ }} values reach run: steps through env only."""
    if not (WORKFLOWS / name).is_file():
        pytest.skip(f"{name} is not in this repository")
    for job_id, job in _jobs(name).items():
        for step in job["steps"]:
            assert "${{" not in step.get("run", ""), f"{name}:{job_id}"


def test_auto_merge_runs_only_for_dependabot():
    condition = _jobs("dependabot-auto-merge.yml")["auto-merge"]["if"]
    assert "github.event.pull_request.user.login == 'dependabot[bot]'" in condition
    assert (
        "github.event.pull_request.head.repo.full_name == github.repository"
        in condition
    )
    assert "startsWith(github.event.pull_request.head.ref, 'dependabot/')" in condition


def test_auto_merge_merges_only_the_merge_verdict():
    script = _run_text("dependabot-auto-merge.yml", "auto-merge")
    case = script[script.index('case "$verdict" in') : script.index("esac")]
    assert re.search(r"^\s*merge\) ;;$", case, re.M), "only 'merge' falls through"
    assert case.count("exit 0") == 2, "major and every other verdict stop here"
    assert "--auto" not in case
    merges = re.findall(r"gh pr merge [^\n]*", script)
    assert [m for m in merges if "--auto" in m] == [
        'gh pr merge "$PR" --repo "$REPO" --auto --squash'
    ]
    assert script.index("--auto --squash") > script.index("esac")
    # Never untested: auto-merge only when main requires the CI check.
    assert script.index('grep -Fxq "$REQUIRED_CHECK"') < script.index("--auto --squash")
    assert "gh pr review" not in script, "a workflow never approves"


def test_the_lock_refresh_refuses_before_it_runs_anything():
    if not (WORKFLOWS / "dependabot-lock-refresh.yml").is_file():
        pytest.skip("no lock refresh in this repository")
    jobs = _jobs("dependabot-lock-refresh.yml")
    steps = jobs["regenerate"]["steps"]
    names = [s.get("name", s.get("uses", "")) for s in steps]
    paths = names.index("Only dependency files changed")
    relock = names.index("Re-lock the Python dependencies")
    assert paths < relock
    assert "dependabot_refresh.py paths" in steps[paths]["run"]
    assert "dependabot_refresh.py generated" in _run_text(
        "dependabot-lock-refresh.yml", "regenerate"
    )
    push = _run_text("dependabot-lock-refresh.yml", "push")
    assert push.index("dependabot_refresh.py generated") < push.index("git commit")
    # The App's token exists only in the job that runs nothing from the PR.
    assert "create-github-app-token" not in yaml.safe_dump(jobs["regenerate"])
    assert jobs["push"]["permissions"] == {}


# --- classify -------------------------------------------------------------------


def _commit(kind, login="dependabot[bot]"):
    return {
        "login": login,
        "message": "deps(deps): bump x\n\nupdated-dependencies:\n- dependency-name: x\n"
        f"  update-type: version-update:semver-{kind}\n  dependency-group: pip-minor-patch\n",
    }


@pytest.mark.parametrize(
    "commits, verdict",
    [
        ([_commit("minor")], "merge"),
        ([_commit("patch"), _commit("minor")], "merge"),
        ([_commit("minor"), _commit("major")], "major"),
        ([_commit("major")], "major"),
        ([{"login": "dependabot[bot]", "message": "bump x"}], "review"),
        ([_commit("patch"), _commit("patch", login="someone")], "review"),
        ([], "review"),
    ],
)
def test_classify(commits, verdict):
    assert gate.classify(commits)[0] == verdict


# --- the lock refresh's checks --------------------------------------------------


def test_paths_accepts_dependency_files_only():
    assert refresh.check_paths(["requirements.txt"]) == (True, False)
    assert refresh.check_paths(
        ["frontend/package.json", "frontend/package-lock.json"]
    ) == (
        False,
        True,
    )
    for bad in (
        ["requirements.txt", "scripts/requirements_lock.py"],
        ["frontend/package.json", "Makefile"],
        [".github/workflows/requirements.txt"],
        [],
    ):
        with pytest.raises(refresh.RefreshError):
            refresh.check_paths(bad)


def test_generated_accepts_only_what_the_refresh_writes():
    ok = [
        "requirements-lock.txt",
        "requirements-lock-test.txt",
        "requirements-prod.txt",
        "installer/alpine/requirements-lock-alpine.txt",
        "packaging/freebsd-ports/sysutils/sysmanage/files/packagejsons/frontend/package-lock.json",
    ]
    assert refresh.check_generated(ok) == ok
    for bad in (
        "requirements.txt",
        "Makefile",
        "frontend/package.json",
        ".github/x.yml",
    ):
        with pytest.raises(refresh.RefreshError):
            refresh.check_generated([bad])


def test_the_derive_line_follows_requirements():
    requires = [
        "a>=1",
        "b==2",
        "c==3 ; sys_platform == 'linux'",
        "pytest==9.2.0",
        "z==1",
    ]
    wanted = [
        "a>=1",
        "b==2.1",
        "c==3.1 ; sys_platform == 'linux'",
        "new>=1",
        "pytest>=9.0.3",
    ]
    out = refresh.update_requires(
        requires, wanted, ["z==2", "pytest-cov"], ["pytest==9.2.0"]
    )
    assert out == [
        "a>=1",
        "b==2.1",
        "c==3.1 ; sys_platform == 'linux'",
        "new>=1",
        "pytest>=9.0.3",
        "pytest==9.2.0",
        "z==2",
    ]


def test_the_real_derive_line_is_left_alone_when_current():
    lock = ROOT / refresh.TEST_LOCK
    if not lock.is_file():
        pytest.skip("no test lock in this repository")
    text = lock.read_text(encoding="utf-8")
    wanted = refresh.source_lines(
        (ROOT / "requirements.txt").read_text(encoding="utf-8")
    )
    others = refresh.lines_of(ROOT, "requirements-dev.txt")
    fixed = refresh.constraint_pins(ROOT)
    assert refresh.rewrite_derive(text, wanted, others, fixed) == text
    bumped = [w.replace("black==", "black==999.") for w in wanted]
    new = refresh.rewrite_derive(text, bumped, others, fixed)
    line = next(x for x in new.splitlines() if x.startswith(refresh.DERIVE_LINE))
    assert all(b in line or f"'{b}'" in line for b in bumped)


def test_pkgjsons_are_copied(tmp_path):
    origin = tmp_path / "frontend" / "package.json"
    origin.parent.mkdir()
    origin.write_text('{"v": 2}')
    copy = (
        tmp_path
        / "packaging/freebsd-ports/sysutils/x/files/packagejsons/frontend/package.json"
    )
    copy.parent.mkdir(parents=True)
    copy.write_text('{"v": 1}')
    assert refresh.copy_pkgjsons(tmp_path) == [copy.relative_to(tmp_path).as_posix()]
    assert copy.read_text() == '{"v": 2}'


# --- the watcher ----------------------------------------------------------------


class FakeApi:
    """The REST calls the watcher makes, answered from memory."""

    def __init__(self, prs=(), checks=None, issues=(), commits=None, alerts=None):
        self.prs, self.checks, self.issues = list(prs), checks or {}, list(issues)
        self.commits, self.alerts, self.calls = commits or {}, alerts, []

    def pages(self, path, key=None):
        del key  # the fake answers with the list itself
        if "/check-runs" in path:
            return self.checks.get(path.split("/commits/")[1].split("/")[0], [])
        if "/commits?" in path:
            return self.commits.get(int(path.split("/pulls/")[1].split("/")[0]), [])
        if "/pulls?" in path:
            return self.prs
        if "/issues?" in path:
            return self.issues
        if self.alerts is None:
            raise gate.ApiError(403, "Resource not accessible by integration")
        return self.alerts

    def call(self, method, path, body=None):
        self.calls.append((method, path, body))
        return {"number": 7}, None


NOW = datetime(2026, 12, 29, tzinfo=timezone.utc)


def _pr(number, auto=True, created="2026-12-28T00:00:00Z", login="dependabot[bot]"):
    return {
        "number": number,
        "title": f"bump {number}",
        "html_url": f"https://github.com/o/r/pull/{number}",
        "user": {"login": login},
        "head": {"sha": f"{number:040d}"},
        "auto_merge": {"merge_method": "squash"} if auto else None,
        "created_at": created,
    }


def _major_commits():
    return [
        {
            "author": {"login": "dependabot[bot]"},
            "commit": {"message": _commit("major")["message"]},
        }
    ]


def test_watch_opens_one_issue_for_a_failure_a_major_and_a_stale_pr():
    api = FakeApi(
        prs=[
            _pr(1),
            _pr(2, auto=False),
            _pr(3, created="2026-12-01T00:00:00Z"),
            _pr(4, login="x"),
        ],
        checks={
            f"{1:040d}": [
                {"name": "lint", "status": "completed", "conclusion": "failure"},
                {
                    "name": "All CI checks passed",
                    "status": "completed",
                    "conclusion": "failure",
                },
            ]
        },
        commits={2: _major_commits()},
        alerts=[],
    )
    summary, _ = gate.watch(api, api, "o/r", "bceverly", NOW)
    assert summary == "opened #7"
    method, path, body = api.calls[-1]
    assert (method, path) == ("POST", "/repos/o/r/issues")
    assert body["title"] == "Dependabot needs you" and body["assignees"] == ["bceverly"]
    text = body["body"]
    assert "#1" in text and "All CI checks passed, lint" in text
    assert "#2" in text and "major" in text
    assert "#3" in text and "open 28 days" in text
    assert "#4" not in text


def test_watch_waits_for_running_checks():
    api = FakeApi(
        prs=[_pr(1)],
        checks={
            f"{1:040d}": [
                {"name": "a", "status": "completed", "conclusion": "failure"},
                {"name": "b", "status": "in_progress", "conclusion": None},
            ]
        },
        alerts=[],
    )
    assert gate.watch(api, api, "o/r", "bceverly", NOW)[0] == "nothing to report"


def test_watch_edits_in_place_and_comments_only_on_new_items():
    items = [("pr2-review", "review", "old item")]
    issue = {"number": 5, "title": gate.TITLE, "body": gate.render(items, [])}
    api = FakeApi(
        prs=[_pr(2, auto=False)],
        commits={2: _major_commits()},
        issues=[issue],
        alerts=[],
    )
    summary, _ = gate.watch(api, api, "o/r", "bceverly", NOW)
    assert summary == "updated #5, nothing new"
    assert all(method == "PATCH" for method, _, _ in api.calls)
    api = FakeApi(
        prs=[_pr(2, auto=False), _pr(3, auto=False)],
        commits={2: _major_commits(), 3: _major_commits()},
        issues=[issue],
        alerts=[],
    )
    summary, _ = gate.watch(api, api, "o/r", "bceverly", NOW)
    assert summary == "updated #5, 1 new item(s)"
    assert (
        api.calls[-1][1] == "/repos/o/r/issues/5/comments"
        and "#3" in api.calls[-1][2]["body"]
    )


def test_watch_closes_the_issue_when_nothing_is_left():
    issue = {"number": 5, "title": gate.TITLE, "body": ""}
    api = FakeApi(issues=[issue], alerts=[])
    assert gate.watch(api, api, "o/r", "bceverly", NOW)[0] == "closed #5"
    assert api.calls == [
        (
            "PATCH",
            "/repos/o/r/issues/5",
            {"state": "closed", "state_reason": "completed"},
        )
    ]


def test_alerts_without_a_fix_are_listed_and_a_missing_permission_is_said():
    alerts = [
        {
            "number": 9,
            "html_url": "https://github.com/o/r/security/dependabot/9",
            "security_vulnerability": {
                "package": {"name": "left-pad"},
                "first_patched_version": None,
            },
            "security_advisory": {"severity": "high", "summary": "bad"},
        },
        {
            "number": 10,
            "html_url": "u",
            "security_vulnerability": {"first_patched_version": {"identifier": "2"}},
        },
    ]
    items, warnings = gate.alert_items(FakeApi(alerts=alerts), "o/r")
    assert [key for key, _, _ in items] == ["alert9"] and not warnings
    items, warnings = gate.alert_items(FakeApi(alerts=None), "o/r")
    assert not items and "Dependabot alerts: Read" in warnings[0]
    items, warnings = gate.alert_items(None, "o/r")
    assert not items and warnings


def test_recorded_keys_round_trip():
    items = [("b", "stale", "x"), ("a", "failed", "y")]
    assert gate.recorded_keys(gate.render(items, ["w"])) == {"a", "b"}


# --- dependabot.yml -------------------------------------------------------------


def test_dependabot_config_groups_majors_and_assigns_no_one():
    config = yaml.safe_load(
        (ROOT / ".github" / "dependabot.yml").read_text(encoding="utf-8")
    )
    for update in config["updates"]:
        ecosystem = update["package-ecosystem"]
        assert "assignees" not in update, ecosystem
        assert update["cooldown"]["default-days"] == 7, ecosystem
        groups = update["groups"]
        prefix = {"github-actions": "github-actions"}.get(ecosystem, ecosystem)
        assert groups[f"{prefix}-minor-patch"]["update-types"] == ["minor", "patch"]
        assert groups[f"{prefix}-major"]["update-types"] == ["major"]
        assert groups[f"{prefix}-major"]["patterns"] == ["*"]
        if ecosystem == "github-actions":
            assert update["schedule"]["interval"] == "monthly"


def test_the_watcher_follows_the_ci_workflow():
    ci = WORKFLOWS / "ci.yml"
    trigger = _on(_workflow("dependabot-watch.yml"))
    assert _workflow("ci.yml")["name"] in trigger["workflow_run"]["workflows"]
    assert trigger["workflow_run"]["branches"] == ["dependabot/**"]
    assert "schedule" in trigger and ci.is_file()


# --- keep-locked: the cooldown never downgrades (#688, 2026-12-29) ---------------


def _upload_times(times):
    def upload_time(name, version):
        return datetime.fromisoformat(times[(name, version)])

    return upload_time


def test_keep_locked_exempts_only_locked_versions_newer_than_the_cutoff(tmp_path):
    (tmp_path / "requirements-lock.txt").write_text(
        "psycopg==3.3.11 \\\n    --hash=sha256:aa\nidna==3.10 \\\n    --hash=sha256:bb\n"
    )
    (tmp_path / "requirements-lock-test.txt").write_text(
        "Regex==2026.12.27 ; python_version >= '3.11' \\\n    --hash=sha256:cc\n"
    )
    times = {
        ("psycopg", "3.3.11"): "2026-12-23T12:50:46+00:00",
        ("idna", "3.10"): "2024-09-15T00:00:00+00:00",
        ("Regex", "2026.12.27"): "2026-12-28T01:56:54+00:00",
    }
    out = tmp_path / "uv.toml"
    kept = refresh.keep_locked(
        out, "2026-12-22T17:00:00Z", root=tmp_path, upload_time=_upload_times(times)
    )
    assert kept == ["psycopg", "regex"]
    text = out.read_text()
    assert text.startswith("[pip]\nexclude-newer-package = {")
    # One second past the pinned file's upload: the locked version stays
    # resolvable, anything uploaded after it is still held back.
    assert '"psycopg" = "2026-12-23T12:50:47Z"' in text
    assert '"regex" = "2026-12-28T01:56:55Z"' in text
    assert "idna" not in text


def test_keep_locked_writes_an_empty_table_when_nothing_is_new(tmp_path):
    (tmp_path / "requirements-lock.txt").write_text(
        "idna==3.10 \\\n    --hash=sha256:bb\n"
    )
    out = tmp_path / "uv.toml"
    times = {("idna", "3.10"): "2024-09-15T00:00:00+00:00"}
    assert not refresh.keep_locked(
        out, "2026-12-22T17:00:00Z", root=tmp_path, upload_time=_upload_times(times)
    )
    assert out.read_text() == "[pip]\nexclude-newer-package = {  }\n"


def test_keep_locked_needs_the_cutoff(monkeypatch, tmp_path):
    monkeypatch.delenv("UV_EXCLUDE_NEWER", raising=False)
    assert refresh.main(["keep-locked", str(tmp_path / "uv.toml")]) == 1


def test_the_cooldown_relock_keeps_what_the_locks_pin():
    """The cooldown branch of the refresh writes the keep-locked settings and
    points uv at them before it re-locks; security updates skip both."""
    workflow = (ROOT / ".github/workflows/dependabot-lock-refresh.yml").read_text()
    run = workflow[workflow.index("UV_EXCLUDE_NEWER=") :]
    run = run[: run.index("make lock-requirements")]
    assert "dependabot_refresh.py keep-locked" in run
    assert 'UV_CONFIG_FILE="$RUNNER_TEMP/uv-keep-locked.toml"' in run
    assert run.index("export UV_EXCLUDE_NEWER") < run.index("keep-locked")
