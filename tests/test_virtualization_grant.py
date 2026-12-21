# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The virtualization grant (server ROADMAP 28.3, Bryan's decision 2026-12-20).

virsh, virt-install, qemu-img, the ISO builders and ``usermod -aG
libvirt|kvm|lxd`` left every base sudoers file: with the arguments the KVM
and LXD plans hand them each could make the agent's account root.  A host
has them only while it is a virtualization host:

* absent by default (no base file grants them, and the agent runs them as
  itself while the drop-in is not there);
* put in place by the root helper (op ``grant``) only when the server's
  signed plan says ``"grants": {"virtualization": true}``, before the plan's
  steps, with the helper's own copy of the rules;
* taken away by a signed ``false`` (KVM turned off), after the steps;
* kept on upgrade by a host that already ran VMs (``grant-migrate``).
"""

# pylint: disable=unused-import,redefined-outer-name  # pytest fixtures

import json
import os
import shutil
import subprocess
import time
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, patch

import pytest

from src.security import pq_channel
from src.sysmanage_agent.core import agent_privileges, root_helper
from src.sysmanage_agent.core.sudo_allowlist import (
    GRANT_MARKERS,
    GRANT_PATHS,
    GRANT_TOOLS,
    SUDOERS_GRANTS,
    tools_for,
)
from src.sysmanage_agent.operations import host_grants, plan_steps
from src.sysmanage_agent.operations.generic_deployment import GenericDeployment
from tests.agent_helper_support import _helper  # noqa: F401
from tests.agent_helper_files_support import HOST, server, sign  # noqa: F401

POSIX = pytest.mark.skipif(os.name == "nt", reason="the helper is POSIX only")
SIGNED = pytest.mark.skipif(
    os.name == "nt" or not pq_channel.supported(), reason="no ML-DSA-87 here"
)
DROPIN = "sysmanage-agent-virtualization"


# ----------------------------------------------- absent by default


def test_no_base_sudoers_file_grants_a_virtualization_tool():
    for family, paths in SUDOERS_GRANTS.items():
        assert not paths & GRANT_PATHS["virtualization"], family
    for system in ("Linux", "FreeBSD", "NetBSD", "OpenBSD"):
        assert not tools_for(system) & GRANT_TOOLS["virtualization"], system


@pytest.fixture
def unprivileged(monkeypatch, tmp_path):
    monkeypatch.setattr(agent_privileges, "is_root", lambda: False)
    monkeypatch.setattr(agent_privileges, "_sudo_installed", lambda: True)
    monkeypatch.setattr(agent_privileges, "_host_system", lambda: "Linux")
    marker = tmp_path / "virtualization"
    monkeypatch.setitem(GRANT_MARKERS, "virtualization", str(marker))
    return marker


def test_without_the_grant_virsh_runs_as_the_agent(
    unprivileged,
):  # pylint: disable=unused-argument
    assert agent_privileges.elevate(["virsh", "list", "--all"]) == [
        "virsh",
        "list",
        "--all",
    ]
    assert "sudo" not in agent_privileges.elevate_shell("virsh list --all")


def test_with_the_grant_virsh_goes_through_sudo(unprivileged):
    unprivileged.write_text("granted")
    assert agent_privileges.elevate(["virsh", "list", "--all"]) == [
        "sudo",
        "-n",
        "virsh",
        "list",
        "--all",
    ]
    assert not agent_privileges.granted("virsh", "FreeBSD")
    assert not agent_privileges.granted("systemctl", "Linux")


# ----------------------------------------------- the helper's grant op


@pytest.fixture
def env(helper, server, tmp_path, monkeypatch):
    part = helper.load_part("plan")
    real = helper.load_part
    monkeypatch.setattr(helper, "load_part",
                        lambda name: part if name == "plan" else real(name))  # fmt: skip
    sudoers_d = tmp_path / "sudoers.d"
    sudoers_d.mkdir(mode=0o750)
    part["SUDOERS_D"] = str(sudoers_d)
    part["GRANT_STATE_DIR"] = str(tmp_path / "grants")
    part["GRANT_OWNER"] = (os.getuid(), os.getgid())
    part["SYSTEM"] = "linux"
    checked = []

    def visudo_ok(path):
        with open(path, encoding="utf-8") as handle:
            checked.append(handle.read())
        return True

    part["_visudo_ok"] = visudo_ok
    rules = {"playbooks": {"server_identity_sha256": server["pin"], "host_id": HOST},
             "plan_steps": {"enabled": True, "deny_prefixes": [], "max_timeout": 3600}}  # fmt: skip

    def call(request):
        path = tmp_path / "rules.json"
        path.write_text(json.dumps(rules), encoding="utf-8")
        path.chmod(0o644)
        return helper.handle_request(request, str(path), str(tmp_path / "state"))

    def refused(request):
        with pytest.raises(helper.Refused) as caught:
            call(request)
        return caught.value.code

    def grant(state, grants, name="virtualization"):
        plan = {"plan": {"commands": [{"argv": ["sh", "-c", "true"]}]}}
        if grants is not None:
            plan["plan"]["grants"] = grants
        return {"op": "grant", "grant": name, "state": state,
                "envelope": sign(server, plan, "apply_deployment_plan"),
                "announcement": server["document"]}  # fmt: skip

    return SimpleNamespace(part=part, call=call, refused=refused, grant=grant,
                           dropin=sudoers_d / DROPIN, checked=checked, rules=rules,
                           marker=tmp_path / "grants" / "virtualization")  # fmt: skip


@SIGNED
def test_a_signed_plan_puts_the_grant_in_place(env):
    answer = env.call(env.grant("on", {"virtualization": True}))
    assert answer == {
        "ok": True,
        "grant": "virtualization",
        "state": "on",
        "changed": True,
    }
    assert env.dropin.read_text() == env.part["VIRTUALIZATION_SUDOERS"]
    assert oct(env.dropin.stat().st_mode & 0o777) == "0o440"
    assert env.checked == [env.part["VIRTUALIZATION_SUDOERS"]]
    assert not [p for p in env.dropin.parent.iterdir() if p.name.startswith(".")]
    # The public marker the agent and the capability probe look at.
    assert env.marker.read_text() == "on\n"
    assert oct(env.marker.stat().st_mode & 0o777) == "0o644"
    assert oct(env.marker.parent.stat().st_mode & 0o777) == "0o755"


@SIGNED
def test_the_same_signed_plan_never_grants_twice(env):
    request = env.grant("on", {"virtualization": True})
    env.call(request)
    assert env.refused(request) == "replayed"


@SIGNED
@pytest.mark.parametrize("grants", [None, {}, {"virtualization": False},
                                    {"virtualization": "true"}, {"virtualization": 1}])  # fmt: skip
def test_a_plan_that_does_not_say_so_grants_nothing(env, grants):
    assert env.refused(env.grant("on", grants)) == "not_signed"
    assert not env.dropin.exists()


@SIGNED
def test_unsigned_unknown_and_non_linux_requests_are_refused(env):
    assert (
        env.refused({"op": "grant", "grant": "virtualization", "state": "on"})
        == "unsigned"
    )
    assert env.refused(env.grant("on", {"root": True}, name="root")) == "bad_request"
    assert env.refused(env.grant("maybe", {"virtualization": True})) == "bad_request"
    env.part["SYSTEM"] = "freebsd14"
    assert env.refused(env.grant("on", {"virtualization": True})) == "bad_request"
    assert not env.dropin.exists()


@SIGNED
def test_a_signed_false_takes_the_grant_away(env):
    env.call(env.grant("on", {"virtualization": True}))
    answer = env.call(env.grant("off", {"virtualization": False}))
    assert answer["changed"] is True and not env.dropin.exists()
    assert not env.marker.exists()
    assert env.call(env.grant("off", {"virtualization": False}))["changed"] is False
    env.call(env.grant("on", {"virtualization": True}))
    assert env.refused(env.grant("off", {"virtualization": True})) == "not_signed"
    assert env.dropin.exists()


@SIGNED
def test_a_grant_visudo_refuses_is_never_put_in_place(env):
    env.part["_visudo_ok"] = lambda path: False
    assert env.refused(env.grant("on", {"virtualization": True})) == "bad_grant"
    assert list(env.dropin.parent.iterdir()) == []
    assert not env.marker.exists()


@SIGNED
def test_a_sudoers_directory_others_may_write_is_refused(env):
    env.dropin.parent.chmod(0o777)
    try:
        assert env.refused(env.grant("on", {"virtualization": True})) == "denied_path"
    finally:
        env.dropin.parent.chmod(0o750)


@SIGNED
def test_plan_steps_off_in_the_rules_turns_grants_off_too(env):
    env.rules["plan_steps"]["enabled"] = False
    assert env.refused(env.grant("on", {"virtualization": True})) == "op_disabled"


@POSIX
def test_the_grant_is_valid_sudoers_and_grants_exactly_its_paths(helper, tmp_path):
    content = helper.load_part("plan")["VIRTUALIZATION_SUDOERS"]
    words = content.replace(",", " ").split()
    paths = {w for w in words if w.startswith("/")}
    assert paths == GRANT_PATHS["virtualization"]
    assert "ALL=(ALL) NOPASSWD:" in content and " sh" not in content
    for tool in ("usermod",):
        assert f"/usr/sbin/{tool} *" not in content
    visudo = shutil.which("visudo") or "/usr/sbin/visudo"
    if not os.access(visudo, os.X_OK):
        pytest.skip("no visudo on this machine")
    target = tmp_path / "grant"
    target.write_text(content)
    target.chmod(0o440)
    done = subprocess.run(
        [visudo, "-c", "-f", str(target)], capture_output=True, check=False
    )
    assert done.returncode == 0, done.stdout + done.stderr


# ----------------------------------------------- kept on upgrade


@pytest.fixture
def migrate(helper, tmp_path, monkeypatch):
    part = helper.load_part("plan")
    sudoers_d = tmp_path / "sudoers.d"
    sudoers_d.mkdir(mode=0o750)
    part["SUDOERS_D"] = str(sudoers_d)
    part["GRANT_STATE_DIR"] = str(tmp_path / "grants")
    part["GRANT_OWNER"] = (os.getuid(), os.getgid())
    part["SYSTEM"] = "linux"
    part["_visudo_ok"] = lambda path: True
    state = tmp_path / "state"
    monkeypatch.setattr(helper, "platform_paths", lambda system=None: ("r", str(state)))
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.delenv("SUDO_USER", raising=False)
    return SimpleNamespace(
        part=part, dropin=sudoers_d / DROPIN, marker=state / "grants-migrated"
    )


@POSIX
def test_a_host_that_ran_vms_keeps_the_grant_once(migrate):
    migrate.part["_libvirt_host"] = lambda: True
    assert migrate.part["grant_migrate_main"]([]) == 0
    assert migrate.dropin.read_text() == migrate.part["VIRTUALIZATION_SUDOERS"]
    assert migrate.marker.exists()
    assert (migrate.dropin.parent.parent / "grants" / "virtualization").exists()
    migrate.dropin.unlink()  # turned off later: a second upgrade leaves it off
    assert migrate.part["grant_migrate_main"]([]) == 0
    assert not migrate.dropin.exists()


@POSIX
def test_a_host_without_vms_gets_no_grant(migrate):
    migrate.part["_libvirt_host"] = lambda: False
    assert migrate.part["grant_migrate_main"]([]) == 0
    assert not migrate.dropin.exists() and migrate.marker.exists()


@SIGNED
def test_the_marker_directory_is_readable_under_the_helpers_umask(env):
    """The helper runs under umask 077; the agent (and the capability probe)
    must still see the marker (found on lab28-vg, 2026-12-20)."""
    old = os.umask(0o077)
    try:
        env.call(env.grant("on", {"virtualization": True}))
    finally:
        os.umask(old)
    assert oct(env.marker.parent.stat().st_mode & 0o777) == "0o755"


@POSIX
def test_migrate_runs_under_an_administrators_sudo(migrate, monkeypatch):
    """``sudo apt upgrade`` hands SUDO_USER down to the package scripts (found
    on lab28-vg, 2026-12-20): the migration must still run there."""
    migrate.part["_libvirt_host"] = lambda: True
    monkeypatch.setenv("SUDO_USER", "ubuntu")
    migrate.part["grant_migrate_main"]([])
    assert migrate.dropin.exists() and migrate.marker.exists()


@POSIX
def test_migrate_does_nothing_through_sudo_or_off_linux(migrate, monkeypatch):
    migrate.part["_libvirt_host"] = lambda: True
    monkeypatch.setenv("SUDO_USER", "sysmanage-agent")
    migrate.part["grant_migrate_main"]([])
    monkeypatch.delenv("SUDO_USER")
    migrate.part["SYSTEM"] = "freebsd14"
    migrate.part["grant_migrate_main"]([])
    assert not migrate.dropin.exists() and not migrate.marker.exists()


@POSIX
def test_libvirt_host_is_the_group_or_a_domain(migrate, monkeypatch):
    grp = pytest.importorskip("grp")
    member = SimpleNamespace(gr_mem=["sysmanage-agent"])
    monkeypatch.setattr(grp, "getgrnam", lambda name: member)
    assert migrate.part["_libvirt_host"]()
    monkeypatch.setattr(grp, "getgrnam", Mock(side_effect=KeyError("libvirt")))
    migrate.part["HELPER"]["find_tool"] = lambda names, path=None: None
    assert not migrate.part["_libvirt_host"]()


# ----------------------------------------------- the agent's half


def test_wanted_reads_only_known_grants_and_booleans():
    plan = {"grants": {"virtualization": True, "root": True, "x": "yes"}}
    assert host_grants.wanted(plan, True) == ["virtualization"]
    assert host_grants.wanted(plan, False) == []
    assert host_grants.wanted({"grants": {"virtualization": False}}, False) == [
        "virtualization"
    ]
    assert host_grants.wanted({"grants": ["virtualization"]}, True) == []
    assert host_grants.wanted({}, True) == []


@pytest.mark.asyncio
async def test_apply_asks_the_helper_with_the_signed_command(monkeypatch):
    monkeypatch.setattr(host_grants, "is_root", lambda: False)
    monkeypatch.setattr(plan_steps, "uses_helper", lambda: True)
    monkeypatch.setattr(
        root_helper, "signed_fields", lambda agent=None: {"envelope": {}}
    )
    request = AsyncMock(return_value={"ok": True})
    monkeypatch.setattr(root_helper, "request", request)
    assert await host_grants.apply({"grants": {"virtualization": True}}, True) is None
    request.assert_awaited_once_with(
        {"op": "grant", "grant": "virtualization", "state": "on", "envelope": {}}
    )
    request.return_value = {"ok": False, "code": "not_signed", "detail": "no"}
    error = await host_grants.apply({"grants": {"virtualization": False}}, False)
    assert error and "could not be removed" in error


@pytest.mark.asyncio
async def test_apply_needs_no_grant_as_root_and_a_helper_otherwise(monkeypatch):
    plan = {"grants": {"virtualization": True}}
    monkeypatch.setattr(host_grants, "is_root", lambda: True)
    assert await host_grants.apply(plan, True) is None
    monkeypatch.setattr(host_grants, "is_root", lambda: False)
    monkeypatch.setattr(plan_steps, "uses_helper", lambda: False)
    assert "root helper" in await host_grants.apply(plan, True)
    assert await host_grants.apply({}, True) is None


def _deployment():
    agent = Mock()
    agent.send_message = AsyncMock()
    return GenericDeployment(agent)


def _spawner(code):
    async def _fake(*_argv, **_kwargs):
        proc = AsyncMock()
        proc.returncode = code
        proc.pid = 4242
        proc.communicate = AsyncMock(return_value=(b"", b""))
        proc.kill = Mock()
        proc.wait = AsyncMock()
        return proc

    return _fake


@pytest.mark.asyncio
@pytest.mark.parametrize("state,code,expected", [
    (True, 0, ["on", "run"]), (True, 1, ["on", "run"]),
    (False, 0, ["run", "off"]), (False, 1, ["run"]),
])  # fmt: skip
async def test_the_plan_grants_before_its_steps_and_takes_away_after_success(
    monkeypatch, state, code, expected
):
    order = []

    async def fake_apply(_plan, wanted_state):
        order.append("on" if wanted_state else "off")

    spawn = _spawner(code)

    async def spawned(*argv, **kwargs):
        order.append("run")
        return await spawn(*argv, **kwargs)

    monkeypatch.setattr(host_grants, "apply", fake_apply)
    plan = {
        "grants": {"virtualization": state},
        "commands": [{"argv": ["virsh", "list"]}],
    }
    with patch("asyncio.create_subprocess_exec", new=spawned):
        result = await _deployment().apply_deployment_plan({"plan": plan})
    assert order == expected
    assert result["success"] is (code == 0)
    if code == 0:
        assert result["results"]["grants"] == {"virtualization": state}


@pytest.mark.asyncio
async def test_a_grant_that_fails_stops_the_plan_before_its_steps(monkeypatch):
    monkeypatch.setattr(host_grants, "apply", AsyncMock(return_value="no helper"))
    spawn = AsyncMock()
    plan = {
        "grants": {"virtualization": True},
        "commands": [{"argv": ["virsh", "list"]}],
    }
    with patch("asyncio.create_subprocess_exec", new=spawn):
        result = await _deployment().apply_deployment_plan({"plan": plan})
    assert result["success"] is False and result["failed_step"] == "grants"
    assert result["errors"] == ["no helper"]
    spawn.assert_not_called()
