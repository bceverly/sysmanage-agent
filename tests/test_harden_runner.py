# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Tests for scripts/check_harden_runner.py (ROADMAP 28.28, CI egress watch).

The checker reads workflow text without a YAML library (the CI gate runs on a
bare Python); these tests hold it to what a YAML parser sees.
"""

import importlib.util
import sys
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parents[1]
SCRIPTS = REPO / "scripts"


def _load():
    sys.path.insert(0, str(SCRIPTS))
    try:
        spec = importlib.util.spec_from_file_location(
            "check_harden_runner", SCRIPTS / "check_harden_runner.py"
        )
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module
    finally:
        sys.path.remove(str(SCRIPTS))


hr = _load()

WORKFLOW = """\
name: Sample
on: [push]
permissions:
  contents: read
jobs:
  six:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7
      - run: echo six
  four:
    runs-on: ubuntu-24.04
    steps:
    # a comment before the first step
    - name: Build
      run: |
        echo four
  in-container:
    runs-on: ubuntu-latest
    container:
      image: mirror.gcr.io/library/python:3.12
    steps:
      - run: echo container
  beast:
    runs-on: [self-hosted, Linux, X64]
    steps:
      - run: echo self-hosted
  matrix:
    runs-on: ${{ matrix.os }}
    steps:
      - run: echo matrix
  mac:
    runs-on: macos-latest
    steps:
      - run: echo mac
  arm:
    runs-on: ubuntu-24.04-arm
    steps:
      - run: echo arm
  anchored:
    runs-on: ubuntu-latest
    steps: &shared
      - run: echo anchored
  alias:
    runs-on: ubuntu-latest
    steps: *shared
  reusable:
    uses: ./.github/workflows/other.yml
"""


def _write(tmp_path, text=WORKFLOW, skips=None):
    folder = tmp_path / ".github" / "workflows"
    folder.mkdir(parents=True)
    path = folder / "sample.yml"
    path.write_text(text, encoding="utf-8")
    if skips is not None:
        (tmp_path / hr.SKIP_FILE).write_text(skips, encoding="utf-8")
    return path


def _missing(path, skips=frozenset()):
    return sorted(job.name for job, _ in hr.problems_in(path, set(skips))[1])


def test_supported_hosted_jobs_without_a_container_are_in_scope(tmp_path):
    """Ubuntu x64 and ARM, macOS and Windows x64; not self-hosted, not a
    job container, not a matrix whose values cannot be read."""
    path = _write(tmp_path)
    assert _missing(path) == ["alias", "anchored", "arm", "four", "mac", "six"]


def test_fix_inserts_the_step_first_and_yaml_agrees(tmp_path, capsys):
    path = _write(tmp_path)
    assert hr.main(["--root", str(tmp_path)]) == 1
    assert "job 'six'" in capsys.readouterr().out
    assert hr.main(["--root", str(tmp_path), "--fix"]) == 0
    jobs = yaml.safe_load(path.read_text())["jobs"]
    for name in ("six", "four", "anchored", "alias", "mac", "arm"):
        first = jobs[name]["steps"][0]
        assert first["uses"].startswith(hr.ACTION + "@")
        assert first["with"] == {"egress-policy": "audit"}
    # The inserted audit step says why it audits, or the gate refuses it.
    assert hr.AUDIT_REASON in path.read_text()
    for name in ("in-container", "beast", "matrix"):
        assert all("harden-runner" not in str(s) for s in jobs[name]["steps"])
    # The original steps follow, unchanged.
    assert jobs["four"]["steps"][1]["name"] == "Build"
    assert jobs["six"]["steps"][2] == {"run": "echo six"}


def test_fix_is_idempotent(tmp_path):
    path = _write(tmp_path)
    hr.main(["--root", str(tmp_path), "--fix"])
    once = path.read_text()
    hr.main(["--root", str(tmp_path), "--fix"])
    assert path.read_text() == once


def test_a_later_step_or_an_unpinned_one_does_not_count(tmp_path):
    later = WORKFLOW.replace(
        "      - run: echo six\n",
        "      - run: echo six\n"
        "      - uses: step-security/harden-runner@"
        "2729a7c62761011636927c1fdd6ae297c79cf96c\n"
        "        with:\n          egress-policy: audit\n",
    )
    path = _write(tmp_path, later)
    assert "six" in _missing(path)
    tagged = WORKFLOW.replace(
        "      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7\n",
        "      - uses: step-security/harden-runner@v2\n"
        "        with:\n          egress-policy: audit\n",
    )
    path.write_text(tagged)
    assert "six" in _missing(path)


def _blocking(endpoints):
    listed = "".join(f"            {endpoint}\n" for endpoint in endpoints)
    return "          egress-policy: block\n          allowed-endpoints: >-\n" + listed


def test_block_policy_is_accepted_with_the_github_endpoints(tmp_path):
    path = _write(tmp_path)
    hr.main(["--root", str(tmp_path), "--fix"])
    path.write_text(
        path.read_text().replace(
            "          egress-policy: audit\n",
            _blocking(hr.GITHUB_BASE + ("pypi.org:443",)),
        )
    )
    assert _missing(path) == ["mac"]  # block is Linux-only
    first = yaml.safe_load(path.read_text())["jobs"]["six"]["steps"][0]["with"]
    assert first["egress-policy"] == "block"
    assert set(first["allowed-endpoints"].split()) == hr.allowed_endpoints(
        path.read_text()
    )


def test_block_without_the_github_endpoints_fails(tmp_path, capsys):
    """Block mode without the Actions service endpoints breaks checkout,
    logs and artifacts in ways that look unrelated (2026-12-26)."""
    path = _write(tmp_path)
    hr.main(["--root", str(tmp_path), "--fix"])
    text = path.read_text()
    path.write_text(text.replace("egress-policy: audit", "egress-policy: block"))
    assert _missing(path) == ["alias", "anchored", "arm", "four", "mac", "six"]
    path.write_text(
        text.replace("          egress-policy: audit\n", _blocking(hr.GITHUB_BASE[1:]))
    )
    assert hr.main(["--root", str(tmp_path)]) == 1
    assert "does not allow github.com:443" in capsys.readouterr().out
    # --fix cannot invent an allowlist: it leaves the file and still fails.
    before = path.read_text()
    assert hr.main(["--root", str(tmp_path), "--fix"]) == 1
    assert path.read_text() == before


def test_the_blocking_jobs_list_every_github_endpoint():
    for path in hr.workflow_paths(REPO):
        for job in yaml.safe_load(path.read_text(encoding="utf-8"))["jobs"].values():
            steps = job.get("steps") or [{}]
            options = steps[0].get("with") or {}
            if options.get("egress-policy") != "block":
                continue
            listed = set(options["allowed-endpoints"].split())
            assert set(hr.GITHUB_BASE) <= listed, path


def test_skip_file_needs_a_reason_and_exempts(tmp_path):
    path = _write(tmp_path, skips="sample.yml:six no outbound calls\n* \n")
    try:
        hr.read_skips(tmp_path / hr.SKIP_FILE)
    except SystemExit as error:
        assert "needs a reason" in str(error)
    else:
        raise AssertionError("an entry without a reason was accepted")
    (tmp_path / hr.SKIP_FILE).write_text("sample.yml:six no outbound calls\n")
    skips = hr.read_skips(tmp_path / hr.SKIP_FILE)
    assert "six" not in _missing(path, skips)
    assert _missing(path, {"*"}) == []


def test_this_repository_passes_and_yaml_agrees():
    assert hr.main(["--root", str(REPO)]) == 0
    skips = hr.read_skips(REPO / hr.SKIP_FILE)
    for path in hr.workflow_paths(REPO):
        jobs = yaml.safe_load(path.read_text(encoding="utf-8"))["jobs"]
        for name, job in jobs.items():
            runs_on = job.get("runs-on")
            hosted = isinstance(runs_on, str) and hr.supported(runs_on)
            if not hosted or "container" in job or "steps" not in job:
                continue
            if {"*", f"{path.name}:{name}"} & skips:
                continue
            assert job["steps"][0]["uses"].startswith(hr.ACTION + "@"), (path, name)


def _first_with(path, job):
    return yaml.safe_load(path.read_text())["jobs"][job]["steps"][0]["with"]


def test_audit_needs_a_reason(tmp_path, capsys):
    """Audit is the exception (2026-12-27): the step must say why its
    endpoints cannot be listed."""
    path = _write(tmp_path)
    hr.main(["--root", str(tmp_path), "--fix"])
    text = path.read_text()
    assert not _missing(path)
    bare = "\n".join(line for line in text.splitlines() if "# Audit only:" not in line)
    path.write_text(bare + "\n")
    assert "six" in _missing(path)
    assert hr.main(["--root", str(tmp_path)]) == 1
    assert "Audit only" in capsys.readouterr().out


def test_block_is_refused_on_macos_and_windows(tmp_path, capsys):
    path = _write(tmp_path)
    hr.main(["--root", str(tmp_path), "--fix"])
    text = path.read_text()
    blocking = text.replace(
        "          egress-policy: audit\n", _blocking(hr.GITHUB_BASE)
    )
    path.write_text(blocking)
    assert _missing(path) == ["mac"]
    assert hr.main(["--root", str(tmp_path)]) == 1
    assert "Linux-only" in capsys.readouterr().out
    assert _first_with(path, "arm")["egress-policy"] == "block"


MATRIX_WORKFLOW = """\
name: Matrix
on: [push]
jobs:
  flow:
    runs-on: ${{ matrix.runner }}
    strategy:
      matrix:
        include:
          - {arch: x86_64, runner: ubuntu-26.04}
          - {arch: aarch64, runner: ubuntu-24.04-arm}
    steps:
      - run: echo flow
  listed:
    runs-on: ${{ matrix.os }}
    strategy:
      matrix:
        os:
          - macos-latest
          - windows-latest
    steps:
      - run: echo listed
  inline:
    runs-on: ${{ matrix.os }}
    strategy:
      matrix:
        os: [ubuntu-latest, 'windows-latest']
    steps:
      - run: echo inline
  arm-windows:
    runs-on: windows-11-arm
    steps:
      - run: echo unsupported
  slim:
    runs-on: ubuntu-slim
    steps:
      - run: echo slim
"""


def test_matrix_runners_are_read_from_the_matrix(tmp_path):
    path = _write(tmp_path, MATRIX_WORKFLOW)
    lines = path.read_text().splitlines(keepends=True)
    runners = {job.name: job.runners for job in hr.parse_jobs(lines)}
    assert runners["flow"] == ["ubuntu-24.04-arm", "ubuntu-26.04"]
    assert runners["listed"] == ["macos-latest", "windows-latest"]
    assert runners["inline"] == ["ubuntu-latest", "windows-latest"]
    # Windows on ARM and ubuntu-slim have no Harden-Runner agent.
    assert _missing(path) == ["flow", "inline", "listed"]


def test_block_on_a_mixed_matrix_is_refused(tmp_path):
    path = _write(tmp_path, MATRIX_WORKFLOW)
    hr.main(["--root", str(tmp_path), "--fix"])
    path.write_text(
        path.read_text().replace(
            "          egress-policy: audit\n", _blocking(hr.GITHUB_BASE)
        )
    )
    assert _missing(path) == ["inline", "listed"]


def test_every_audit_job_here_says_why():
    for path in hr.workflow_paths(REPO):
        text = path.read_text(encoding="utf-8")
        for job in hr.parse_jobs(text.splitlines(keepends=True)):
            if job.steps_line is None:
                continue
            _start, first = hr.first_step(
                text.splitlines(keepends=True), job.steps_line
            )
            if "harden-runner@" in first and hr.AUDIT.search(first):
                assert hr.AUDIT_REASON in first, (path.name, job.name)
