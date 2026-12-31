# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The prebuilt store's producer (prebuild.yml) and its consumers
(build-and-release.yml) stay in step (ROADMAP 28.39).

A build is found in the store by a key over its inputs and values.  If the
release passed other inputs than the producer, it would only miss and build
(safe, but slow again, silently).  If the producer built with another command
than the release, the release would take a build made differently from its
own recipe under the same key: so the build steps must match word for word.

The same file in sysmanage and sysmanage-agent; the agent has no
prebuild.yml (its prebuilt builds all come from workflows the release calls),
so the checks of that workflow skip there.
"""

from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = ROOT / ".github" / "workflows"
FETCH = "./.github/actions/prebuilt-fetch"
PACK = "./.github/actions/prebuilt-pack"


def _load(name):
    return yaml.safe_load((WORKFLOWS / name).read_text(encoding="utf-8"))


def _steps(job):
    return job.get("steps") or []


def _step(job, name):
    found = [s for s in _steps(job) if s.get("name") == name]
    assert len(found) == 1, f"{name!r}: {len(found)} steps"
    return found[0]


def _uses(job, action):
    return [s for s in _steps(job) if s.get("uses") == action]


def _legs(job):
    return {
        (leg["name"], leg["image"], leg["platform"])
        for leg in job["strategy"]["matrix"]["include"]
    }


# (producer job, [release jobs], the build step both run, its inputs env)
ITEMS = [
    (
        "sysmanage-nginx",
        # riscv64, ppc64le and s390x are cross-built in minutes
        # (build-sysmanage-nginx-cross, ROADMAP 28.37): not prebuilt.
        ["build-sysmanage-nginx"],
        "Build nginx",
        "PREBUILT_NGINX_INPUTS",
    ),
]


@pytest.fixture(name="producer", scope="module")
def fixture_producer():
    if not (WORKFLOWS / "prebuild.yml").is_file():
        pytest.skip("this repository has no prebuild.yml")
    return _load("prebuild.yml")


@pytest.fixture(name="release", scope="module")
def fixture_release():
    return _load("build-and-release.yml")


def test_the_lock_and_inputs_are_the_same_in_both(producer, release):
    names = [k for k in producer["env"] if k.startswith("PREBUILT_")]
    assert "PREBUILT_LOCK" in names
    for name in names:
        assert release["env"].get(name) == producer["env"][name], name


@pytest.mark.parametrize("item", ITEMS, ids=[i[0] for i in ITEMS])
def test_every_release_leg_is_prebuilt_the_same_way(producer, release, item):
    job_name, release_jobs, build_step, inputs_env = item
    job = producer["jobs"][job_name]
    assert _legs(job) == set().union(*(_legs(release["jobs"][j]) for j in release_jobs))
    made = _step(job, build_step)
    for name in release_jobs:
        used = _step(release["jobs"][name], build_step)
        assert used["run"] == made["run"], f"{name}: {build_step!r} differs"
        assert used["env"] == made["env"], f"{name}: {build_step!r} env differs"
        fetch = _uses(release["jobs"][name], FETCH)
        assert len(fetch) == 1, name
        assert fetch[0]["with"]["inputs"] == f"${{{{ env.{inputs_env} }}}}"
        assert fetch[0]["with"]["lock"] == "${{ env.PREBUILT_LOCK }}"
        # The release reads with the read-only key, never the write key.
        assert "READ_ACCESS_KEY_ID" in fetch[0]["with"]["access-key-id"]
        assert "steps.prebuilt.outputs.hit != 'true'" in used["if"]
    (check,) = _uses(job, FETCH)
    assert check["with"]["fetch"] == "false"
    assert check["with"]["inputs"] == f"${{{{ env.{inputs_env} }}}}"
    assert len(_uses(job, PACK)) == 1


def test_only_main_writes_and_through_the_one_writer(producer):
    store = producer["jobs"]["store"]
    assert store["uses"] == "./.github/workflows/prebuilt-store.yml"
    assert "refs/heads/main" in store["if"]
    assert "WRITE" not in str(store.get("secrets"))
    # inherit: with a list, the writer's prebuild-environment secrets come
    # through empty (2026-12-30, github/docs#44458).
    assert store.get("secrets") == "inherit"
    for name, job in producer["jobs"].items():
        if name != "store":
            assert job["if"] == "github.ref == 'refs/heads/main'", name


def test_the_writer_keeps_the_write_key_in_its_environment():
    writer = _load("prebuilt-store.yml")
    store = writer["jobs"]["store"]
    assert store["environment"] == "prebuild"
    assert store["permissions"]["id-token"] == "write"
    text = (WORKFLOWS / "prebuilt-store.yml").read_text(encoding="utf-8")
    assert text.count("secrets.PREBUILT_R2_WRITE_ACCESS_KEY_ID") == 1
    assert "PREBUILT_R2_WRITE" not in str(writer["jobs"]["lock"])
    # Nothing required: a release's call inherits a set without the App key.
    declared = writer.get("on", writer.get(True))["workflow_call"].get("secrets") or {}
    assert not [n for n, d in declared.items() if (d or {}).get("required")], declared
    assert not [n for n in declared if "WRITE" in n], declared


# Workflows that make their own builds on main and are called by the release.
SELF_PRODUCING = ["riscv64-wheels.yml", "bsd-runtime.yml", "openbsd-llvm.yml"]


@pytest.mark.parametrize("name", SELF_PRODUCING)
def test_a_self_producing_workflow_packs_what_it_fetches(name):
    """Each job that takes a build from the store also hands the build it
    made to the store under the same item, on main only; a store job (the
    one writer) runs only for this workflow on main, never for a release's
    call."""
    workflow = _load(name)
    fetching = 0
    for job_name, job in workflow["jobs"].items():
        fetch = _uses(job, FETCH)
        if not fetch:
            continue
        fetching += 1
        (pack,) = _uses(job, PACK)
        assert pack["with"]["item"] == fetch[0]["with"]["item"], job_name
        assert "refs/heads/main" in pack["if"], job_name
        assert f"/.github/workflows/{name}@" in pack["if"], job_name
        assert "READ_ACCESS_KEY_ID" in fetch[0]["with"]["access-key-id"], job_name
    assert fetching
    store = workflow["jobs"]["store"]
    assert store["uses"] == "./.github/workflows/prebuilt-store.yml"
    assert "refs/heads/main" in store["if"]
    assert f"/.github/workflows/{name}@" in store["if"]
    assert store.get("secrets") == "inherit"


def test_release_calls_grant_what_the_nested_store_job_asks_for(release):
    """GitHub refuses a run whose called workflow asks for more than the
    calling job grants, even for a job that would be skipped."""
    for job_name, job in release["jobs"].items():
        target = str(job.get("uses", "")).rsplit("/", 1)[-1]
        if target in SELF_PRODUCING:
            perms = job.get("permissions") or {}
            assert perms.get("id-token") == "write", job_name
            assert perms.get("attestations") == "write", job_name
            assert "WRITE" not in str(job.get("secrets")), job_name


def test_no_store_for_what_is_cross_built(producer):
    """The Alpine ppc64le / s390x / riscv64 wheels are cross-built by the
    release in minutes (build-alpine-cross, ROADMAP 28.37): prebuild.yml no
    longer compiles them under QEMU."""
    assert "alpine-wheels" not in producer["jobs"]
    assert "PREBUILT_ALPINE_INPUTS" not in producer["env"]


def _all_jobs():
    for path in sorted(WORKFLOWS.glob("*.yml")):
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        for name, job in (data.get("jobs") or {}).items():
            yield f"{path.name}:{name}", job


def test_a_cache_hit_is_checked_against_the_lock_before_use():
    """An actions/cache restore proves nothing (whoever could write the cache
    chose its bytes): the prebuilt-fetch beside it gets cached: and checks
    the restore against the lock, and only its hit output skips the build.
    On main an unchecked restore would also be packed, attested and locked
    as our own build."""
    checked = 0
    for where, job in _all_jobs():
        fetches = _uses(job, FETCH)
        restores = [
            s for s in _steps(job) if str(s.get("uses", "")).startswith("actions/cache")
        ]
        if not fetches or not restores:
            continue
        for step in fetches:
            assert "cached" in step["with"], f"{where}: prebuilt-fetch without cached:"
            assert "fetch" not in step["with"], f"{where}: fetch: skips the check"
            checked += 1
        for step in _steps(job):
            cond = str(step.get("if", ""))
            if "cache-hit" not in cond:
                continue
            assert str(step.get("uses", "")).startswith(
                "actions/cache/save"
            ), f"{where}: {step.get('name')!r} trusts cache-hit"
        for step in _steps(job):
            for value in (step.get("env") or {}).values():
                assert "cache-hit" not in str(value), f"{where}: {step.get('name')!r}"
    assert checked
