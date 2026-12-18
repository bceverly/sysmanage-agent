# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Never half-applied (ROADMAP 28.2): a multi-step command that validates up
front runs NOTHING when one element of its batch is bad -- not the elements
before it.  Each test builds a batch of good elements, puts one bad element
somewhere in it, and checks that no step ran.  A batch of good elements only
must pass the same up-front check (so a check that refuses everything
fails here too)."""

# pylint: disable=protected-access

import logging
from unittest.mock import AsyncMock, Mock, patch

from hypothesis import example, given
from hypothesis import strategies as st

from src.sysmanage_agent.collection import distro_family
from src.sysmanage_agent.core import agent_utils, bsd_service_control, service_manager
from src.sysmanage_agent.operations import (
    ca_trust,
    package_installation_helpers,
    package_operations,
    repository_batch,
    repository_operations,
    sequence_bounds,
)
from src.sysmanage_agent.operations.generic_deployment import GenericDeployment
from src.sysmanage_agent.operations.package_name_guard import package_name_problem
from src.sysmanage_agent.operations.package_removal_guard import protected_package
from tests.fuzz.fuzz_support import LogCapture, SideEffects, json_values, run, text


def with_one_bad(good, bad):
    """``good`` elements with one ``bad`` element inserted somewhere."""
    return st.tuples(st.lists(good, max_size=6), bad, st.integers(0, 6)).map(
        lambda parts: parts[0][: parts[2]] + [parts[1]] + parts[0][parts[2] :]
    )


# --------------------------------------------------------- command sequence

good_steps = st.one_of(
    st.fixed_dictionaries(
        {"type": st.just("shell"), "command": st.just("true")},
        optional={"timeout": st.integers(1, 600)},
    ),
    st.fixed_dictionaries(
        {"type": st.just("deploy_file"), "path": st.just("/tmp/sysmanage-fuzz/x"),
         "content": st.text(max_size=20)},
        optional={"owner_uid": st.integers(0, 65535), "permissions": st.just("0644")},
    ),
    st.fixed_dictionaries(
        {"type": st.just("wait_condition"), "command": st.just("true"),
         "match": st.just("ok")},
        optional={"timeout": st.integers(1, 60), "interval": st.integers(1, 5)},
    ),
)  # fmt: skip
bad_steps = st.one_of(
    json_values.filter(lambda value: not isinstance(value, dict)),
    st.builds(lambda kind: {"type": kind, "command": "true"},
              json_values.filter(lambda k: k not in sequence_bounds.STEP_TYPES
                                 and k is not None)),
    st.sampled_from([
        {"type": "shell"},
        {"type": "shell", "command": ["id"]},
        {"type": "shell", "command": "true", "timeout": "forever"},
        {"type": "deploy_file", "content": "x"},
        {"type": "deploy_file", "path": "/tmp/x", "content": 5},
        {"type": "deploy_file", "path": "/tmp/x", "content": "\ud800"},
        {"type": "deploy_file", "path": "/tmp/x", "owner_uid": "root"},
        {"type": "wait_condition", "command": "true", "timeout": None},
        {"type": "wait_condition", "command": "true", "match": 5},
        {"type": "wait_condition", "command": "true", "interval": 0},
        {"type": "wait_condition"},
    ]),
)  # fmt: skip


def _deployment():
    agent = Mock()
    agent.config.is_script_execution_enabled.return_value = True
    agent.config.get.return_value = None
    agent.execute_shell_command = AsyncMock(
        return_value={"success": True, "result": {"stdout": "ok"}}
    )
    agent.send_message = AsyncMock()
    agent.create_message = Mock(return_value={})
    deployment = GenericDeployment(agent)
    deployment._deploy_single_file = AsyncMock(return_value={"success": True})
    return deployment, agent


@given(with_one_bad(good_steps, bad_steps))
@example([{"type": "deploy_file", "path": "/tmp/x", "content": "a"}, "junk"])
@example([{"type": "shell", "command": "true"}, {"type": "reboot_and_pray"}])
def test_a_command_sequence_with_one_bad_step_runs_no_step(steps):
    deployment, agent = _deployment()
    with SideEffects() as guard, LogCapture() as logs, patch(
        "src.sysmanage_agent.operations.script_approval.check_enabled",
        return_value=None,
    ):
        result = run(deployment.execute_command_sequence({"steps": steps}))
    assert result["success"] is False
    agent.execute_shell_command.assert_not_called()
    deployment._deploy_single_file.assert_not_called()
    assert not guard.calls
    assert logs.warned()


@given(st.lists(good_steps, min_size=1, max_size=8))
def test_a_sequence_of_good_steps_passes_the_up_front_check(steps):
    assert sequence_bounds.steps_refusal(steps) is None


# ------------------------------------------------------------- deploy_files

good_files = st.fixed_dictionaries(
    {"path": st.just("/tmp/sysmanage-fuzz/f"), "content": st.text(max_size=20)},
    optional={"permissions": st.just("0600"), "owner_uid": st.integers(0, 999),
              "owner_gid": st.integers(0, 999)},
)  # fmt: skip
bad_files = st.sampled_from(
    [
        {"content": "x"},
        {"path": "", "content": "x"},
        {"path": "/tmp/x"},
        {"path": "/tmp/x", "content": None},
        {"path": "/tmp/x", "content": ["x"]},
        {"path": "/tmp/x", "content": "\udfff"},
        {"path": "/tmp/\x00x", "content": "x"},
        {"path": 5, "content": "x"},
        {"path": "/tmp/x", "content": "x", "owner_uid": "-1"},
        {"path": "/tmp/x", "content": "x", "owner_gid": True},
        {"path": "/tmp/x", "content": "x", "owner_uid": -1},
        {"path": "/tmp/x", "content": "x", "expected_sha256": "0" * 64},
        {"path": "/tmp/x", "content": "x", "expected_sha256": 5},
    ]
)


@given(with_one_bad(good_files, bad_files))
def test_a_deployment_with_one_bad_file_writes_no_file(files):
    deployment, _agent = _deployment()
    with SideEffects() as guard, LogCapture() as logs:
        result = run(deployment.deploy_files({"files": files}))
    assert result["success"] is False and result["errors"]
    deployment._deploy_single_file.assert_not_called()
    assert not guard.calls
    assert logs.warned()


@given(st.lists(good_files, min_size=1, max_size=6))
def test_good_files_pass_the_up_front_check(files):
    deployment, _agent = _deployment()
    run(deployment.deploy_files({"files": files}))
    assert deployment._deploy_single_file.await_count == len(files)


# ------------------------------------------------------------ repositories

_SHAPE = [
    {"name": ["x"]},
    {"file_path": 5},
    {},
    {"name": "x\ny"},
    {"type": {"a": 1}, "name": "x"},
]
FAMILIES = {
    distro_family.DEBIAN: st.fixed_dictionaries(
        {"name": st.from_regex(r"\Appa:[a-z]{1,8}/[a-z]{1,8}\Z")}
    ),
    distro_family.RHEL: st.fixed_dictionaries(
        {"name": st.from_regex(r"\A[a-z][a-z0-9_-]{0,20}\Z")}
    ),
    distro_family.SUSE: st.fixed_dictionaries(
        {"name": st.from_regex(r"\A[a-z][a-z0-9_-]{0,20}\Z")}
    ),
}
# What each operation itself refuses on the way in, by family and action
# (a name an operation never hands to a program is not refused here).
BAD = {
    (distro_family.DEBIAN, "delete"): ["ppa:-x/y", "ppa:a/b c"],
    # "copr:-x" is a plain repo id, as the delete itself allows (after --).
    (distro_family.RHEL, "delete"): ["-x/copr", "copr:a/b\n"],
    (distro_family.RHEL, "enable"): ["-x", "--setopt=gpgcheck=0", "a b", "a/b"],
    (distro_family.RHEL, "disable"): ["-x", "a b"],
    (distro_family.SUSE, "delete"): ["-x", "a/b"],
    (distro_family.SUSE, "enable"): ["-x", "a b"],
    (distro_family.SUSE, "disable"): ["-x", ""],
}


def _bad_entries(family, action):
    names = [{"name": name} for name in BAD.get((family, action), [])]
    return st.sampled_from(_SHAPE + names)


@given(
    st.sampled_from(sorted(FAMILIES)),
    st.sampled_from(["delete", "enable", "disable"]),
    st.data(),
)
def test_a_repository_batch_with_one_bad_entry_changes_nothing(family, action, data):
    repositories = data.draw(
        with_one_bad(FAMILIES[family], _bad_entries(family, action))
    )
    operations = repository_operations.ThirdPartyRepositoryOperations(Mock())
    operations._detect_linux_distro = AsyncMock(return_value={"family": family})
    operations._change_repository = AsyncMock(return_value={"success": True})
    handler = getattr(operations, f"{action}_third_party_repositories")
    with SideEffects() as guard, LogCapture() as logs, patch.object(
        repository_operations.platform, "system", return_value="Linux"
    ):
        result = run(handler({"repositories": repositories}))
    assert result["success"] is False
    operations._change_repository.assert_not_called()
    assert not guard.calls
    assert logs.warned()


@given(st.sampled_from(sorted(FAMILIES)), st.data())
def test_a_batch_of_good_repositories_passes_the_up_front_check(family, data):
    repositories = data.draw(st.lists(FAMILIES[family], min_size=1, max_size=5))
    for action in ("delete", "enable", "disable"):
        assert (
            repository_batch.batch_problem("Linux", family, repositories, action)
            is None
        )


# ---------------------------------------------------------- service control

good_services = st.from_regex(r"\A[a-z][a-z0-9_-]{0,20}\Z")
bad_services = st.sampled_from(["-x", "/etc/x.service", "a\n", "..", ".hidden", "a b"])


@given(with_one_bad(good_services, bad_services), st.sampled_from(["start", "enable"]))
def test_a_service_list_with_one_bad_name_controls_no_service(services, action):
    processor = agent_utils.MessageProcessor(Mock(), logging.getLogger("fuzz.services"))
    processor._process_service_control_action = AsyncMock(
        return_value={"success": True}
    )
    processor._collect_roles_after_service_change = AsyncMock()
    with SideEffects() as guard, LogCapture() as logs, patch.object(
        agent_utils, "is_running_privileged", return_value=True
    ), patch.object(bsd_service_control, "bsd_system", return_value=None), patch.object(
        service_manager, "detect_manager", return_value=("systemd", "systemctl")
    ):
        result = run(
            processor._handle_service_control({"action": action, "services": services})
        )
    assert result["success"] is False
    processor._process_service_control_action.assert_not_called()
    assert not guard.calls
    assert logs.warned()


# ------------------------------------------------------------ CA anchors

good_anchors = st.from_regex(r"\A[a-z0-9][a-z0-9_-]{0,20}\.crt\Z").map(
    lambda name: "/usr/local/share/ca-certificates/" + name
)
bad_anchors = st.one_of(
    st.sampled_from(["/etc/shadow", "/usr/local/share/ca-certificates/../x.crt",
                     "/usr/local/share/ca-certificates/-x.crt", "relative.crt", 5, None]),
    text,
)  # fmt: skip


@given(with_one_bad(good_anchors, bad_anchors))
def test_a_trust_refresh_with_one_bad_anchor_runs_nothing(paths):
    runner = Mock()
    with patch.object(ca_trust.os, "lstat") as lstat, patch.object(
        ca_trust.os.path, "realpath", side_effect=lambda path: path
    ):
        lstat.return_value = Mock(st_mode=0o100644)
        result = ca_trust.refresh_ca_trust({"anchor_paths": paths}, "debian", runner)
    if any(
        ca_trust._shape_problem(path, ca_trust._LAYOUTS["debian"]) for path in paths
    ):
        assert result["success"] is False
        runner.assert_not_called()


# ---------------------------------------------------------------- packages

package_entries = st.fixed_dictionaries(
    {"package_name": st.one_of(text, json_values)},
    optional={
        "package_manager": st.one_of(
            st.sampled_from(["apt", "dnf", "brew"]), json_values
        )
    },
)


@given(st.lists(package_entries, max_size=8))
def test_no_malformed_or_protected_package_reaches_a_package_manager(packages):
    """Install and uninstall report bad entries per package (the server
    shows each one's outcome); none of them may reach a manager."""
    log = logging.getLogger("fuzz.packages")
    valid, _failed = package_installation_helpers.validate_packages(packages, log)
    for entry in valid:
        assert (
            package_name_problem(entry["package_name"], entry.get("package_manager"))
            is None
        )
    valid, _failed = package_operations._validate_uninstall_packages(packages, log)
    for entry in valid:
        assert (
            package_name_problem(entry["package_name"], entry.get("package_manager"))
            is None
        )
        assert protected_package(entry["package_name"]) is None
