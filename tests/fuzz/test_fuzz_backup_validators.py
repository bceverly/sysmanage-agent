# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Backup, clone, restore and other request validators, fuzzed (ROADMAP
28.2).  A refusal is the validator's own exception (PolicyError and the
like); anything else escaping is a bug."""

# pylint: disable=protected-access

import contextlib
import ipaddress
import math
import posixpath
import uuid
from unittest.mock import patch

import pytest
from hypothesis import example, given
from hypothesis import strategies as st

from src.sysmanage_agent.backup import (
    av_exclusion,
    clone,
    gone_repos,
    job_validation,
    proxy_access,
    replicas,
    storage_reach,
    transfer,
)
from src.sysmanage_agent.collection import network_sweep
from src.sysmanage_agent.utils import native_logging
from src.sysmanage_agent.offsite_cloud import datasets
from src.sysmanage_agent.operations import (
    config_mgmt_spec,
    network_discovery_operations,
    plan_steps,
    sequence_bounds,
    swap_file,
    ubuntu_pro_operations,
)
from tests.fuzz.fuzz_support import json_objects, json_values, objects_with, text

REFUSALS = (
    job_validation.PolicyError,
    gone_repos.GoneRefused,
    datasets.DatasetError,
    swap_file.SwapRefused,
)
RUN_ID = str(uuid.UUID(int=1))

# One arbitrary value each; the validator refuses it or accepts it.
SINGLE = [
    lambda v: job_validation.check_uuid(v, "id"),
    lambda v: job_validation.check_path_patterns("keep_paths", v),
    job_validation.check_mount_points,
    job_validation.check_hook_option,
    job_validation.check_snapshot,
    job_validation.check_seal,
    job_validation.check_key,
    job_validation.check_address,
    job_validation.check_account,
    lambda v: job_validation.check_policy(v, zfs_mounts=lambda: ()),
    lambda v: job_validation.confined_path(v, job_validation.BACKUP_ROOTS, "path"),
    lambda v: job_validation.storage_mount_point(v, lambda: ("/tank/backups",)),
    proxy_access.valid_host_name,
    proxy_access.check_ca,
    proxy_access.check_host_proxy,
    proxy_access.check_bandwidth,
    proxy_access.check_storage_proxy,
    proxy_access.check_post_quantum_tls,
    replicas.check_url,
    replicas.check_ca,
    replicas.check_pin,
    replicas.check_replicas,
    lambda v: clone.check_request(v, RUN_ID),
    lambda v: transfer.check_request(v, RUN_ID),
    lambda v: transfer.check_grant(v, RUN_ID),
    gone_repos.check_path,
    lambda v: gone_repos.check_list(v if isinstance(v, dict) else {}),
    lambda v: gone_repos.check_destroy(v if isinstance(v, dict) else {}),
    datasets.valid_dataset,
    datasets.valid_snapshot,
    swap_file.check_size,
    ubuntu_pro_operations.valid_pro_token,
    ubuntu_pro_operations.valid_pro_service,
    av_exclusion.valid_exe,
    storage_reach.valid_address,
    config_mgmt_spec.env_allowed,
    config_mgmt_spec.timeout_ok,
    config_mgmt_spec.content_ok,
    network_sweep.clamp_rate,
    sequence_bounds.steps_refusal,
    sequence_bounds.progress_type,
]


@pytest.mark.parametrize(
    "check", SINGLE, ids=lambda check: getattr(check, "__name__", "lambda")
)
@given(value=json_values)
@example(value=math.inf)
@example(value=-math.inf)
@example(value=math.nan)
@example(value=[[]])
@example(value={"role": []})
@example(value="\ud800")  # a lone surrogate: check_key raised
def test_a_validator_refuses_but_never_raises_anything_else(check, value):
    # A refusal is the expected outcome; any other exception fails the test.
    with contextlib.suppress(*REFUSALS):
        check(value)


_ROLES = st.one_of(st.sampled_from(sorted(job_validation.ROLES)), json_values)
policies = objects_with(
    [
        "policy_id",
        "role",
        "jobs",
        "target",
        "replicas",
        "offsite",
        "encrypt_key",
        "trusted_key",
    ],
    st.one_of(
        json_values,
        st.just(str(uuid.UUID(int=7))),
        st.sampled_from(sorted(job_validation.ROLES)),
        st.fixed_dictionaries(
            {},
            optional={
                "mount_point": st.sampled_from(["/srv/b", "/mnt/x", "//srv/b", "/etc"]),
                "repo_dir": st.sampled_from(["repo", "..", "a/b", "-x"]),
                "proxy": json_values,
            },
        ),
        st.dictionaries(
            st.sampled_from(["capture", "prune", "check", "seal"]), json_objects
        ),
    ),
)


@given(policies)
@example({"policy_id": str(uuid.UUID(int=7)), "role": []})
@example({"policy_id": str(uuid.UUID(int=7)), "role": {"host": 1}})
def test_a_backup_policy_is_refused_never_raised(params):
    try:
        policy = job_validation.check_policy(params, zfs_mounts=lambda: ())
    except job_validation.PolicyError:
        return
    assert policy["role"] in job_validation.ROLES
    assert policy["mount_point"].startswith("/") and ".." not in policy["repository"]


@given(st.one_of(text, json_values))
@example("//srv/x")
@example("/srv/../etc")
def test_a_confined_path_stays_inside_its_roots(value):
    try:
        path = job_validation.confined_path(value, job_validation.BACKUP_ROOTS, "path")
    except job_validation.PolicyError:
        return
    assert path == posixpath.normpath(path)
    assert any(
        path == root or path.startswith(root + "/")
        for root in job_validation.BACKUP_ROOTS
    )


@given(
    st.sampled_from(job_validation.BACKUP_ROOTS), st.from_regex(r"\A[a-z0-9_-]{1,20}\Z")
)
def test_a_path_under_a_backup_root_is_accepted(root, name):
    assert job_validation.confined_path(
        f"{root}/{name}", job_validation.BACKUP_ROOTS, "p"
    )


@given(st.one_of(text, json_values))
@example("//srv/x")
def test_a_storage_path_is_absolute_and_normalized(value):
    try:
        path = gone_repos.check_path(value)
    except gone_repos.GoneRefused:
        return
    assert path.startswith("/") and not path.startswith("//")
    assert posixpath.normpath(path) == path and path != "/"


@given(st.one_of(text, json_values))
@example("pkg\n")  # "$" let a trailing newline through
def test_an_accepted_address_is_an_ip_or_a_host_name(address):
    if not storage_reach.valid_address(address):
        return
    assert "/" not in address and not any(char.isspace() for char in address)
    try:
        ipaddress.ip_address(address)
    except ValueError:
        assert address[0] != "-" and ":" not in address


@given(st.one_of(text, json_values))
def test_an_accepted_uuid_is_canonical(value):
    try:
        text_form = job_validation.check_uuid(value, "id")
    except job_validation.PolicyError:
        return
    assert str(uuid.UUID(text_form)) == text_form


@given(st.uuids())
def test_a_uuid_is_accepted(value):
    assert job_validation.check_uuid(str(value), "id") == str(value)


@given(st.integers(1, 8).map(lambda gib: gib * 1024))
def test_a_whole_gib_swap_size_is_accepted(size):
    try:
        assert swap_file.check_size(size) == size
    except swap_file.SwapRefused:
        assert not swap_file.MIN_SIZE_MB <= size <= swap_file.MAX_SIZE_MB


@given(
    st.one_of(
        st.sampled_from([math.inf, -math.inf, math.nan, "1e999", 1e308]), json_values
    )
)
@example(math.inf)
def test_a_server_number_of_infinity_falls_back_to_the_default(value):
    """``json.loads`` reads ``Infinity``; ``int()`` of it raised
    OverflowError past ``except (TypeError, ValueError)`` (28.2 fuzz)."""
    assert plan_steps._timeout({"timeout": value}) >= 1
    assert network_discovery_operations._clamp_interval(value) > 0
    assert network_sweep.clamp_rate(value) > 0
    with patch.object(native_logging.logging.handlers, "SysLogHandler") as handler:
        native_logging._syslog_remote_handler("agent", "log.example", value, None, None)
    assert 0 < handler.call_args.kwargs["address"][1] < 65536
