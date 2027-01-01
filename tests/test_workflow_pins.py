# Copyright (c) 2024-2027 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""A release cannot change without a commit of ours (audit of 2026-12-21).

The same file in sysmanage and sysmanage-agent (scripts/sync_cross_tooling.py).
Each test names one way a CI, release or package result used to move on its
own, and fails if it comes back:

* container images by tag only (a re-pushed tag changes the build), and the
  QEMU registration image run --privileged with no tag at all;
* release and publish jobs on ubuntu-latest, which GitHub moves to a new
  Ubuntu on its own schedule (the test workflows stay on -latest on purpose);
* tools fetched as "the latest release" or installed from PyPI unpinned in
  the jobs that build, sign or publish (komac, snapcraft, pip, copr-cli,
  polib, wheel, setuptools, cyclonedx-bom);
* the BSD private Pythons built from requirements-prod.txt's ranges instead
  of the hash-pinned lock;
* npm install (a fresh resolve) where a package-lock.json exists.
"""

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = ROOT / ".github" / "workflows"
# bsd-runtime.yml: the release's BSD private Python jobs (called by it).
RELEASE_WORKFLOWS = (
    "build-and-release.yml",
    "build-openbsd-packages.yml",
    "bsd-runtime.yml",
)
IMAGE_PINS = ROOT / ".github" / "image-pins.txt"
QUOTES = " '\""
DIGEST = r"@sha256:[0-9a-f]{64}"
# Base images by name: a reference to one of these must carry a digest.
BASE = (
    r"(?:docker\.io/|quay\.io/rockylinux/)?(?:library/)?(?:almalinux|alpine|ubuntu|rockylinux|python|debian|"
    r"fedora|centos|archlinux|amazonlinux|node|golang|rust|busybox|"
    r"tonistiigi/binfmt|moby/buildkit)"
)
TAG_REF = re.compile(
    r"(?<![\w./-])" + BASE + r":[A-Za-z0-9._-]+(?![A-Za-z0-9._-]|@sha256)"
)


def _code_lines(path):
    """(number, line) of every line that is not a comment or a step name."""
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        stripped = line.strip()
        if stripped.startswith("#") or re.match(r"-?\s*name:", stripped):
            continue
        yield number, line.split(" # ", 1)[0]


def _workflows():
    return sorted(WORKFLOWS.glob("*.yml"))


def test_binfmt_runs_only_by_digest():
    problems = []
    for path in _workflows():
        for number, line in _code_lines(path):
            if "tonistiigi/binfmt" in line and not re.search(
                r"BINFMT_IMAGE: mirror\.gcr\.io/tonistiigi/binfmt:qemu-v[\d.]+"
                + DIGEST
                + r"\s*$",
                line,
            ):
                problems.append(f"{path.name}:{number}: {line.strip()}")
            if (
                "--privileged" in line
                and "--install" in line
                and "$BINFMT_IMAGE" not in line
            ):
                problems.append(f"{path.name}:{number}: {line.strip()}")
    assert not problems, (
        "Register QEMU with the digest-pinned BINFMT_IMAGE (the workflow's env:"
        " block), never tonistiigi/binfmt by tag:\n  " + "\n  ".join(problems)
    )


def test_container_images_carry_a_digest():
    problems = []
    for path in _workflows():
        for number, line in _code_lines(path):
            computed = re.search(r"(?<![\w./-])" + BASE + r":\$", line)
            if TAG_REF.search(line) or (computed and "pinned_image.sh" not in line):
                problems.append(f"{path.name}:{number}: {line.strip()}")
            # A job or service container in a release workflow.  The test
            # workflows' postgres service containers stay on their tag, like
            # their runners stay on ubuntu-latest: the early warning.
            image = re.match(r"\s*-?\s*image:\s*(\S+:\S+)\s*$", line)
            if (
                image
                and path.name in RELEASE_WORKFLOWS
                and "${{" not in image.group(1)
                and not re.search(DIGEST, image.group(1))
            ):
                problems.append(f"{path.name}:{number}: {line.strip()}")
    assert not problems, (
        "Pin these images as <tag>@sha256:<multi-arch index digest> (see the"
        " comment above the workflow's env: block for how), or, for a tag the"
        " workflow computes, through scripts/pinned_image.sh and"
        " .github/image-pins.txt:\n  " + "\n  ".join(problems)
    )


def _image_pins():
    pins = {}
    for line in IMAGE_PINS.read_text(encoding="utf-8").splitlines():
        if line.strip() and not line.startswith("#"):
            tag, ref = line.split()
            assert re.fullmatch(re.escape(tag) + DIGEST, ref), line
            pins[tag] = ref
    return pins


def test_every_computed_image_tag_is_pinned():
    pins = _image_pins()
    wanted = set()
    for path in _workflows():
        text = path.read_text(encoding="utf-8")
        if 'pinned_image.sh "alpine:' in text:
            for versions in re.findall(r"alpine-version: \[([^\]]+)\]", text):
                wanted |= {"alpine:" + v.strip(QUOTES) for v in versions.split(",")}
        if 'pinned_image.sh "ubuntu:' in text:
            for versions in re.findall(r"^\s+release: \[([^\]]+)\]", text, re.M):
                wanted |= {"ubuntu:" + v.strip(QUOTES) for v in versions.split(",")}
            for name in re.findall(r"^\s+- release: (\w+)\s*$", text, re.M):
                wanted.add(f"ubuntu:{name}")
    missing = sorted(wanted - set(pins))
    assert not missing, (
        f"Add these to {IMAGE_PINS.relative_to(ROOT)} (docker buildx imagetools"
        f" inspect <tag>, then the index digest): {missing}"
    )


@pytest.mark.parametrize("name", RELEASE_WORKFLOWS)
def test_release_jobs_name_their_runner(name):
    path = WORKFLOWS / name
    if not path.exists():
        pytest.skip(f"{name} is not in this repository")
    latest = [f"{name}:{n}" for n, line in _code_lines(path) if "ubuntu-latest" in line]
    assert not latest, (
        "Release and publish jobs run on ubuntu-26.04 (a named image), never"
        " ubuntu-latest, which GitHub moves on its own:\n  " + "\n  ".join(latest)
    )


def _release_text():
    return "\n".join(
        line
        for path in _workflows()
        if path.name in RELEASE_WORKFLOWS
        for _, line in _code_lines(path)
    )


def test_tools_are_pinned_not_latest():
    text = _release_text()
    assert "releases/latest" not in text, "download a pinned release, with its digests"
    assert re.search(r'KOMAC_VERSION: "\d+\.\d+\.\d+"', text)
    assert re.search(r"KOMAC_SHA256: [0-9a-f]{64}\b", text)
    assert re.search(r"KOMAC_SHA512: [0-9a-f]{128}\b", text)
    assert "sha256sum -c" in text and "sha512sum -c" in text
    snaps = re.findall(r"snap install .*\bsnapcraft\b.*", text)
    assert snaps and all(
        re.search(r"--channel \d+\.x/stable\b", s) for s in snaps
    ), snaps


@pytest.mark.parametrize(
    "unpinned",
    [
        "pip3 download pip ",
        "--unlocked pip",
        "pip3 install copr-cli",
        "pip install --quiet polib",
        "pip install --upgrade pip wheel setuptools",
        "pip3 install --upgrade pip",
        "pip3 install cyclonedx-bom",
        "--no-binary :all: 2>/dev/null || true",
    ],
)
def test_release_tools_come_from_hashed_files(unpinned):
    assert unpinned not in _release_text(), (
        f"'{unpinned}' installs whatever PyPI has today: use the hash-pinned"
        " requirements-lock-pip.txt, requirements-copr.txt,"
        " requirements-release-tools.txt or make_sbom.py instead"
    )


def test_hashed_tool_files_pin_every_package():
    for name in ("requirements-copr.txt", "requirements-release-tools.txt"):
        joined = re.sub(r"\\\n\s*", " ", (ROOT / name).read_text(encoding="utf-8"))
        entries = [
            line.split("#", 1)[0].strip()
            for line in joined.splitlines()
            if line.strip() and not line.lstrip().startswith("#")
        ]
        assert entries, name
        for entry in entries:
            assert re.fullmatch(
                r"[A-Za-z0-9_.-]+==\S+(?:\s*;[^-]+?)?(?:\s+--hash=sha256:[0-9a-f]{64})+",
                entry,
            ), f"{name}: not 'name==version --hash=sha256:...': {entry[:80]}"


def test_bsd_runtimes_build_from_the_lock():
    text = _release_text()
    calls = re.findall(
        r"(?:build-runtime\.sh|installer/cross/build\.sh)[^\n]*(?:\n[^\n]*){0,2}", text
    )
    assert calls
    for call in calls:
        assert "requirements-prod.txt" not in call, call
    assert "requirements-lock.txt installer/bsd-python/runtime-extras.txt" in text
    for key in re.findall(r"key: bsd-runtime-[^\n]+", text):
        assert (
            "'requirements-lock.txt'" in key and "requirements-prod.txt" not in key
        ), key


def test_npm_installs_from_the_lockfile():
    problems = []
    for path in _workflows():
        for number, line in _code_lines(path):
            if re.search(r"\bnpm install\b(?!\s+-g\b)", line):
                problems.append(f"{path.name}:{number}: {line.strip()}")
    assert not problems, "use npm ci (the package-lock.json):\n  " + "\n  ".join(
        problems
    )


# Secrets a job may read without the `release` environment: CI-only tokens
# (tests, coverage, scanners, the automation app).  Signing keys, publish and
# store credentials and DOCS_REPO_TOKEN must sit behind `release`, whose
# branch rule and reviewers GitHub enforces whatever a branch's copy of the
# workflow says (ROADMAP 28.14, sysmanage docs/security/build-boxes.md).
_NO_ENVIRONMENT_OK = {
    "GITHUB_TOKEN",
    "AUTO_MERGE_TOKEN",
    "CODECOV_TOKEN",
    "SONAR_TOKEN",
    "SEMGREP_APP_TOKEN",
    "SAFETY_API_KEY",
    "SNYK_TOKEN",
    "SYSMANAGE_APP_CLIENT_ID",
    "SYSMANAGE_APP_PRIVATE_KEY",
    # The prebuilt store's read-only key (ROADMAP 28.39): it can only read
    # build outputs, and nothing read is used unless its bytes match the
    # lock in git and its attestation verifies (.github/actions/prebuilt-fetch).
    "PREBUILT_R2_ACCOUNT_ID",
    "PREBUILT_R2_READ_ACCESS_KEY_ID",
    "PREBUILT_R2_READ_SECRET_ACCESS_KEY",
}
# Secrets that sit behind another environment than `release`: the prebuilt
# store's write key lives only in `prebuild` (main branch only), read by
# prebuilt-store.yml's store job.
_OTHER_ENVIRONMENTS = {
    "prebuild": {
        "PREBUILT_R2_WRITE_ACCESS_KEY_ID",
        "PREBUILT_R2_WRITE_SECRET_ACCESS_KEY",
    },
}
_KNOWN_EXCEPTIONS = {
    # A scheduled read-only query of the OBS build service; an environment
    # with reviewers would hold every scheduled run.  Open (Bryan): a
    # separate read-only OBS account for it.
    ("os-freshness.yml", "os-freshness"): {"OBS_USERNAME", "OBS_PASSWORD"},
}


def _workflow_jobs(path):
    """``{job: text}`` for each top-level job of a workflow file."""
    text = path.read_text(encoding="utf-8")
    if "\njobs:\n" not in text:
        return {}
    body = text.split("\njobs:\n", 1)[1]
    parts = re.split(r"\n  (?=[A-Za-z0-9_-]+:\n)", "\n" + body)
    return {p.split(":", 1)[0].strip(): p for p in parts if p.strip()}


def test_publish_secrets_sit_behind_the_release_environment():
    offenders = []
    for path in sorted(WORKFLOWS.glob("*.yml")):
        for job, text in _workflow_jobs(path).items():
            secrets = set(re.findall(r"secrets\.([A-Z0-9_]+)", text))
            if re.search(r"^    environment:\s*release\b", text, re.M):
                continue
            allowed = _NO_ENVIRONMENT_OK | _KNOWN_EXCEPTIONS.get(
                (path.name, job), set()
            )
            env = re.search(r"^    environment:\s*([A-Za-z0-9_-]+)", text, re.M)
            if env:
                allowed = allowed | _OTHER_ENVIRONMENTS.get(env.group(1), set())
            if secrets - allowed:
                offenders.append(f"{path.name}:{job}: {sorted(secrets - allowed)}")
    assert not offenders, offenders
