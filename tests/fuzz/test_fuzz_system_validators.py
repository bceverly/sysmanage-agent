# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Service, account, path, hostname and log-redaction validators, fuzzed
(ROADMAP 28.2).  See test_fuzz_package_validators for the three kinds of
property."""

# pylint: disable=protected-access

import ntpath
import os
import posixpath
from unittest.mock import patch

import pytest
from hypothesis import assume, example, given
from hypothesis import strategies as st

from src.sysmanage_agent.collection import quarantine_paths
from src.sysmanage_agent.core import bsd_service_control, service_manager
from src.sysmanage_agent.operations import account_validation, ca_trust
from src.sysmanage_agent.operations.hostname_operations import HostnameOperations
from src.sysmanage_agent.utils import log_redaction
from tests.fuzz.fuzz_support import json_objects, json_values, run, text

names = st.one_of(text, json_values)
KINDS = sorted(service_manager._SERVICE_NAMES)
_TOOLS = {
    "systemd": "/usr/bin/systemctl",
    "openrc": ("/sbin/rc-service", "/sbin/rc-update"),
    "launchd": "/bin/launchctl",
    "sc": "C:\\Windows\\System32\\sc.exe",
}

# ----------------------------------------------------------------- services


@given(st.sampled_from(KINDS), names)
@example("systemd", "/etc/x.service")
@example("systemd", "-x")
@example("sc", "x start= auto")
def test_an_accepted_service_name_is_never_an_option_or_a_path(kind, name):
    if not service_manager.valid_service_name(kind, name):
        return
    assert name[0] not in "-." and "/" not in name and ".." not in name
    assert "\n" not in name and "=" not in name


@given(st.sampled_from(KINDS), st.from_regex(r"\A[a-z][a-z0-9_-]{0,40}\Z"))
def test_a_plain_service_name_is_accepted_everywhere(kind, name):
    assert service_manager.valid_service_name(kind, name)


@given(
    st.sampled_from(KINDS),
    st.one_of(st.sampled_from(service_manager.CONTROL_ACTIONS), names),
    names,
)
def test_a_control_command_is_built_only_for_a_service_name(kind, action, name):
    with patch.object(
        service_manager, "detect_manager", return_value=(kind, _TOOLS[kind])
    ):
        try:
            argv = service_manager.build_control_cmd(action, name)
        except service_manager.InvalidServiceName:
            return
    assert action in service_manager.CONTROL_ACTIONS
    assert service_manager.valid_service_name(kind, name)
    if kind == "systemd":
        # "--": whatever follows is a unit, never an option.
        assert argv[argv.index(name) - 1] == "--"
    assert all(isinstance(item, str) for item in argv)


@given(st.one_of(json_values, st.lists(names, max_size=5)))
@example(["sshd", "-x"])
def test_a_service_list_is_accepted_only_when_every_name_is(services):
    with patch.object(
        bsd_service_control, "bsd_system", return_value=None
    ), patch.object(
        service_manager, "detect_manager", return_value=("systemd", "systemctl")
    ):
        ok = service_manager.service_names_ok(services)
    if ok:
        assert all(service_manager.valid_service_name("systemd", s) for s in services)


@given(names)
@example("sshd\n")
@example(5)
@example(["sshd"])
def test_an_accepted_bsd_service_is_one_rc_name(service):
    if not bsd_service_control.valid_service(service):
        return
    assert "\n" not in service and service[0] not in "-." and ".." not in service
    for system in ("FreeBSD", "OpenBSD", "NetBSD"):
        for action in ("start", "enable"):
            argv = bsd_service_control.build_command(system, action, service)
            assert argv is None or all("\n" not in item for item in argv)


@given(st.from_regex(r"\A[a-z_][a-z0-9_-]{0,40}\Z", fullmatch=True))
def test_an_rc_d_name_is_accepted(service):
    assert bsd_service_control.valid_service(service)


# ----------------------------------------------------------------- accounts

SYSTEMS = ["Linux", "Darwin", "FreeBSD", "Windows"]


@given(names, st.sampled_from(SYSTEMS), st.booleans())
def test_an_accepted_account_name_is_never_an_option_or_a_path(name, system, group):
    if not account_validation.name_ok(name, system, group):
        return
    assert name[0] not in "-/" and "/" not in name and "\n" not in name
    if system != "Windows":
        assert len(name) <= 32 and not any(char.isspace() for char in name)


@given(st.from_regex(r"\A[a-z_][a-z0-9_-]{0,19}\Z"), st.sampled_from(SYSTEMS))
def test_a_posix_user_name_is_accepted(name, system):
    assert account_validation.name_ok(name, system)


@given(json_values, st.sampled_from(SYSTEMS))
def test_an_accepted_id_is_a_whole_number_above_root(value, system):
    if account_validation.id_ok(value, system) and value not in (None, ""):
        number = int(str(value))
        assert 1 <= number <= account_validation.MAX_ID
        assert system != "Darwin" or number >= account_validation.MACOS_MIN_ID


@given(json_objects, st.sampled_from(SYSTEMS))
def test_the_account_checks_never_raise(parameters, system):
    for check in (
        account_validation.check_new_user,
        account_validation.check_new_group,
    ):
        refusal = check(parameters, system)
        assert refusal is None or refusal["success"] is False


# -------------------------------------------------------------------- paths

posix_paths = st.one_of(
    names,
    st.builds(
        "/".join,
        st.lists(
            st.sampled_from(["", ".", "..", "etc", "shadow", "tmp", "x"]), max_size=6
        ),
    ),
)


@pytest.mark.skipif(os.name == "nt", reason="the POSIX branch of check_path")
@given(posix_paths)
@example("//etc/shadow")
@example("/etc/../etc/shadow")
def test_an_accepted_quarantine_path_is_absolute_and_normalized(path):
    try:
        accepted = quarantine_paths.check_path(path)
    except quarantine_paths.PathRefused:
        return
    assert accepted == path and path.startswith("/") and not path.startswith("//")
    assert posixpath.normpath(path) == path
    # A system file stays denied whatever way it is spelled.
    if path == "/etc" or path.startswith("/etc/"):
        assert quarantine_paths.denied(path)


@pytest.mark.skipif(os.name == "nt", reason="the POSIX branch of check_path")
@given(st.from_regex(r"\A(?:/[A-Za-z0-9_][A-Za-z0-9_.-]{0,12}){1,5}\Z"))
def test_a_plain_absolute_path_is_accepted(path):
    assume("/./" not in path + "/" and "/../" not in path + "/")
    assert quarantine_paths.check_path(path) == path


_LAYOUTS = sorted(ca_trust._LAYOUTS)


@given(st.sampled_from(_LAYOUTS), names)
@example("debian", "/usr/local/share/ca-certificates/-x.crt")
@example("debian", "/usr/local/share/ca-certificates/../x.crt")
def test_an_accepted_anchor_is_directly_in_the_anchor_directory(key, path):
    layout = ca_trust._LAYOUTS[key]
    if ca_trust._shape_problem(path, layout) is not None:
        return
    pathmod = ntpath if layout.windows else posixpath
    assert pathmod.normpath(path) == path
    assert ca_trust._same(pathmod.dirname(path), layout.anchors, layout)
    assert pathmod.basename(path)[0] not in "-."
    # The file check after it only reads (and here finds nothing).
    assert isinstance(ca_trust.anchor_problem(path, layout), str)


@given(st.sampled_from(_LAYOUTS), st.from_regex(r"\A[a-z0-9][a-z0-9_-]{0,30}\.crt\Z"))
def test_an_anchor_file_name_is_well_formed(key, name):
    layout = ca_trust._LAYOUTS[key]
    pathmod = ntpath if layout.windows else posixpath
    assert ca_trust._shape_problem(pathmod.join(layout.anchors, name), layout) is None


# ----------------------------------------------------------------- hostname


@given(st.one_of(json_values, st.dictionaries(st.just("new_hostname"), names)))
@example({"new_hostname": 5})
@example({"new_hostname": ["a"]})
def test_a_bad_hostname_is_refused_before_anything_runs(parameters):
    operations = HostnameOperations.__new__(HostnameOperations)
    operations.logger = None
    operations.agent = None
    hostname = parameters.get("new_hostname") if isinstance(parameters, dict) else None
    good = isinstance(hostname, str) and operations._validate_hostname(hostname.strip())
    assume(not good)
    result = run(
        operations.change_hostname(parameters if isinstance(parameters, dict) else {})
    )
    assert result["success"] is False


@given(
    st.from_regex(r"\A[a-z0-9](?:[a-z0-9-]{0,20}[a-z0-9])?(?:\.[a-z0-9]{1,10}){0,3}\Z")
)
def test_a_dns_hostname_is_accepted(hostname):
    operations = HostnameOperations.__new__(HostnameOperations)
    assert operations._validate_hostname(hostname)


# ----------------------------------------------------------- log redaction

_SECRET_KEYS = ["password", "new_password", "token", "api_key", "secret",
                "private_key", "content", "authorization", "ssh_keys",
                "Passphrase", "access-key", "cookie"]  # fmt: skip
secrets = st.from_regex(r"\A[A-Za-z0-9]{8,24}\Z")


@given(json_values)
def test_redaction_never_raises(value):
    log_redaction.redact(value)
    log_redaction.redact_text(value)
    described = log_redaction.describe_parameters(value)
    assert "\n" not in described and "\r" not in described
    assert all(32 <= ord(char) < 127 for char in described)


@given(st.sampled_from(_SECRET_KEYS), secrets, json_objects, st.integers(0, 3))
def test_a_value_under_a_secret_key_is_never_returned(key, secret, other, depth):
    structure = {**other, key: secret}
    for _level in range(depth):
        structure = {"outer": [structure]}
    redacted = log_redaction.redact(structure)
    assert secret not in repr(redacted)
    described = log_redaction.describe_parameters({**other, key: secret})
    assert secret not in described.replace(key, "")


@given(st.sampled_from(_SECRET_KEYS), secrets, st.sampled_from(["=", ": ", "="]), text)
def test_a_secret_pair_in_a_log_line_is_cut_out(key, secret, separator, prefix):
    assume(secret not in prefix)
    line = f"{prefix} {key}{separator}{secret}"
    assert secret not in log_redaction.redact_text(line)


@given(json_values, st.integers(1, 200))
def test_one_line_is_one_short_ascii_line(value, limit):
    line = log_redaction.one_line(value, limit)
    assert "\n" not in line and "\r" not in line
    assert len(line) <= limit + 3
    assert all(ord(char) < 128 for char in line)
