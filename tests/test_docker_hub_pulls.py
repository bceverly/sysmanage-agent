# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""No CI image pull depends on Docker Hub accepting the runner (2026-12-16).

The same file in sysmanage and sysmanage-agent.  On 2026-12-16 Docker Hub
refused every pull from GitHub's runners ("incorrect username or password"
for a login that is the runner's own, then 429 from auth.docker.io), and the
release legs, the postgres service containers and the pqnative legs failed.

* A service or job container is pulled before any step runs, so it names a
  copy that is not on Docker Hub (public.ecr.aws/docker/library/...,
  mirror.gcr.io/...).
* A job on a GitHub-hosted runner that pulls in its steps first runs
  .github/actions/harden-docker, which sends Docker Hub pulls to
  mirror.gcr.io (Docker Hub stays the fallback) and drops the runner's login.
* A BuildKit builder gets the same mirror through --buildkitd-config.
"""

import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = ROOT / ".github" / "workflows"
ACTION = ROOT / ".github" / "actions" / "harden-docker" / "action.yml"
USES = "./.github/actions/harden-docker"

# A step that makes the Docker daemon pull.  `docker buildx build` pulls in
# BuildKit, which the builder's own configuration covers (see below).
PULLS = re.compile(
    r"\bdocker\s+(?:run|pull|create|compose)\b|\bdocker\s+buildx\s+create\b"
)
# Registries that are not Docker Hub.  A name with no registry host is
# Docker Hub.
NOT_DOCKER_HUB = re.compile(
    r"^(?:public\.ecr\.aws|mirror\.gcr\.io|ghcr\.io|quay\.io|cgr\.dev|"
    r"registry\.fedoraproject\.org|registry\.opensuse\.org|"
    r"mcr\.microsoft\.com|gcr\.io|[a-z0-9-]+\.pkg\.dev)/"
)


# Jobs whose every pull is from another registry, with the job env variable
# that names the image (checked, so the exemption cannot outlive the image).
OFF_DOCKER_HUB = {"behavior-diff": "MALCONTENT_IMAGE"}


def _workflows():
    for path in sorted(WORKFLOWS.glob("*.y*ml")):
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        yield path.name, data.get("jobs") or {}


def _hosted(job):
    runs_on = job.get("runs-on")
    labels = runs_on if isinstance(runs_on, list) else [runs_on]
    return not any("self-hosted" in str(label) for label in labels)


def _image(spec):
    return spec if isinstance(spec, str) else (spec or {}).get("image")


def test_service_and_job_containers_are_not_on_docker_hub():
    bad = []
    for name, jobs in _workflows():
        for job_id, job in jobs.items():
            images = [_image(s) for s in (job.get("services") or {}).values()]
            if job.get("container"):
                images.append(_image(job["container"]))
            for image in filter(None, images):
                if "${{" not in image and not NOT_DOCKER_HUB.match(image):
                    bad.append(f"{name}:{job_id}: {image}")
    assert not bad, (
        "These containers start before any step, so harden-docker cannot "
        "mirror them; name a copy that is not on Docker Hub "
        "(mirror.gcr.io/library/NAME:TAG for an official image -- not public.ecr.aws, "
        "whose anonymous data limit GitHub's shared runners exhausted on 2026-12-19 -- "
        "mirror.gcr.io/OWNER/NAME@sha256:... otherwise):\n" + "\n".join(bad)
    )


def test_hosted_jobs_harden_docker_before_they_pull():
    bad = []
    for name, jobs in _workflows():
        for job_id, job in jobs.items():
            steps = job.get("steps") or []
            if not _hosted(job):
                continue
            pulls = [
                i for i, s in enumerate(steps) if PULLS.search(str(s.get("run", "")))
            ]
            if not pulls:
                continue
            if job_id in OFF_DOCKER_HUB:
                image = (job.get("env") or {}).get(OFF_DOCKER_HUB[job_id], "")
                if not NOT_DOCKER_HUB.match(image):
                    bad.append(f"{name}:{job_id}: exempt, but pulls {image!r}")
                continue
            harden = [i for i, s in enumerate(steps) if s.get("uses") == USES]
            checkout = [
                i
                for i, s in enumerate(steps)
                if str(s.get("uses", "")).startswith("actions/checkout@")
            ]
            if not harden or harden[0] > pulls[0] or not checkout:
                bad.append(f"{name}:{job_id} (first pull is step {pulls[0]})")
            elif checkout[0] > harden[0]:
                bad.append(f"{name}:{job_id}: harden-docker runs before checkout")
    assert not bad, (
        f"Add `- uses: {USES}` right after the checkout step of each "
        "(it is a local action, so it needs the checkout):\n" + "\n".join(bad)
    )


def test_buildkit_builders_get_the_mirror():
    bad = []
    for name, jobs in _workflows():
        for job_id, job in jobs.items():
            for step in job.get("steps") or []:
                run = str(step.get("run", ""))
                if re.search(r"docker\s+buildx\s+create", run) and (
                    "--buildkitd-config" not in run
                ):
                    bad.append(f"{name}:{job_id}: {step.get('name')}")
    assert not bad, (
        "BuildKit does not read the daemon's mirrors: pass the harden-docker "
        "step's buildkitd-config output with --buildkitd-config:\n" + "\n".join(bad)
    )


def test_the_action_mirrors_and_logs_out():
    text = ACTION.read_text(encoding="utf-8")
    run = yaml.safe_load(text)["runs"]["steps"][0]["run"]
    assert re.search(r"^\s*MIRROR=https://mirror\.gcr\.io\s*$", run, re.MULTILINE)
    assert "docker logout" in run
    # A reload keeps the running containers; a restart would stop them.
    assert "systemctl reload docker" in run and "restart" not in run
    # Never on a shared self-hosted daemon.
    assert 'RUNNER_ENVIRONMENT:-}" != "github-hosted"' in run
    # A failure warns, it never fails the job.
    assert "exit 1" not in run
