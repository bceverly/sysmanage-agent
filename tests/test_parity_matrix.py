# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The platform-parity matrix stays complete and true (ROADMAP 28.16).

parity/matrix.yaml says, for every command the agent accepts and every
periodic report, on each of the fifteen platforms it ships for, whether it
works, does not apply (and why) or is a gap (and which audit entry tracks
it).  It is generated (scripts/build_parity_matrix.py) from the real handler
map, the real capability probes run under each platform's facts, and the
reviewed hand verdicts in parity/overrides.yaml.

These tests fail the build when:

(a) a command or a periodic report exists with no row;
(b) a row lacks a cell for any platform;
(c) a "does not apply" or "gap" cell has no reason (or a gap no audit id);
(d) the committed matrix differs from what the generator produces;
(e) the code refuses a platform -- a refusal string, or a capability probe
    that hides the command there -- while the matrix says works.

Same shape as the route walk that fails a route without an authorization
check: walk the real thing, compare with a reviewed list, refuse anything
unreviewed or stale, and guard the walk itself against going blind.
"""

# pylint: disable=missing-function-docstring,redefined-outer-name

import importlib.util
import sys
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parents[1]
SCRIPTS = REPO / "scripts"


def _load(name):
    if str(SCRIPTS) not in sys.path:
        sys.path.insert(0, str(SCRIPTS))
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


builder = _load("build_parity_matrix")
inventory = builder.inventory
probe = builder.probe


@pytest.fixture(scope="module")
def committed():
    return yaml.safe_load(builder.MATRIX.read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def overrides():
    return builder.load_overrides()


@pytest.fixture(scope="module")
def handlers():
    return probe.handler_map()


@pytest.fixture(scope="module")
def generated(overrides, handlers):
    return builder.build(overrides, handlers)


def _cells(matrix):
    for row in matrix["rows"]:
        for plat, cell in row["cells"].items():
            yield row["id"], plat, cell


# --- guards for the guards ---------------------------------------------------


def test_the_walks_are_not_blind(handlers):
    """If the handler map, the collector walk or the refusal scan stopped
    finding things, every check below would pass on nothing."""
    commands = inventory.commands(handlers)
    assert len(commands) >= 90, f"only {len(commands)} commands found"
    assert {"install_package", "execute_shell", "generic_command"} <= set(commands)
    collectors = inventory.collectors()
    assert len(collectors) >= 20, f"only {len(collectors)} collectors found"
    assert (
        "_send_firewall_status_update" in collectors
        and "run_metrics_loop" in collectors
    )
    sites = inventory.refusal_sites()
    assert len(sites) >= 30, f"only {len(sites)} refusal strings found"


def test_fifteen_platforms_as_the_audit_has():
    assert len(probe.PLATFORM_KEYS) == 15
    assert len(set(probe.PLATFORM_KEYS)) == 15


# --- (a) every command and report has a row ---------------------------------


def test_a_every_command_has_a_row(committed, handlers):
    rows = {row["id"] for row in committed["rows"] if row["kind"] == "command"}
    missing = sorted(set(inventory.commands(handlers)) - rows)
    assert not missing, (
        "Commands with no parity row -- run `make parity-matrix` (and give a "
        "new command a capability group in core/capabilities.py): " + ", ".join(missing)
    )


def test_a_every_periodic_report_has_a_row_or_is_plumbing(committed, overrides):
    mapped = overrides.get("collectors", {})
    plumbing = overrides.get("infrastructure", {})
    unlisted = [
        s for s in inventory.collectors() if s not in mapped and s not in plumbing
    ]
    assert not unlisted, (
        "Periodic reports/background tasks not in parity/overrides.yaml "
        "(collectors, or infrastructure with what they do): " + ", ".join(unlisted)
    )
    rows = {row["id"] for row in committed["rows"] if row["kind"] == "collector"}
    missing = sorted(meta["id"] for meta in mapped.values() if meta["id"] not in rows)
    assert not missing, "Reports with no parity row: " + ", ".join(missing)


def test_a_plumbing_entries_say_what_they_do(overrides):
    for task, purpose in overrides.get("infrastructure", {}).items():
        assert str(purpose).strip(), f"infrastructure task {task} has no description"


# --- (b) a cell for every platform ------------------------------------------


def test_b_every_row_has_a_cell_for_every_platform(committed):
    keys = [p["key"] for p in committed["platforms"]]
    assert keys == list(probe.PLATFORM_KEYS)
    incomplete = [
        f"{row['id']}: {sorted(set(keys) - set(row['cells']))}"
        for row in committed["rows"]
        if set(row["cells"]) != set(keys)
    ]
    assert not incomplete, "Rows missing platforms:\n  " + "\n  ".join(incomplete)


# --- (c) reasons -------------------------------------------------------------


def test_c_every_non_working_cell_has_a_reason(committed):
    reasons = committed["reasons"]
    problems = []
    for row, plat, cell in _cells(committed):
        for state, reason, audit in builder._cell_reasons(
            cell
        ):  # pylint: disable=protected-access
            if state in (builder.NA, builder.GAP, "note") and not reasons.get(reason):
                problems.append(f"{row} on {plat}: {state} without reason text")
            if state == builder.GAP and not audit:
                problems.append(f"{row} on {plat}: gap without an audit id")
    assert not problems, "\n".join(problems)


def test_c_reasons_are_plain_ascii_customer_text(committed):
    for key, text in committed["reasons"].items():
        assert text.isascii(), f"reason {key} is not ASCII"
        assert (
            "Phase" not in text and "ROADMAP" not in text
        ), f"reason {key} names a phase"


def test_c_every_hand_verdict_says_why(overrides):
    for entry in overrides.get("cells", []):
        assert str(
            entry.get("comment", "")
        ).strip(), f"override {entry['rows']} has no comment"


# --- (d) the committed file is what the generator produces -------------------


def test_d_committed_matrix_is_current(generated):
    text = builder.render(generated)
    assert builder.MATRIX.read_text(encoding="utf-8") == text, (
        "parity/matrix.yaml is stale. Fix: run `make parity-matrix` and commit "
        "parity/matrix.yaml (and the docs copy: make parity-matrix "
        "DOCS=../sysmanage-docs/data/parity.yaml)."
    )


def test_d_generation_is_deterministic(overrides, handlers, generated):
    assert builder.build(overrides, handlers) == generated


# --- (e) a refusal never sits under "works" ----------------------------------


def test_e_every_refusal_in_the_code_is_reviewed(committed, overrides):
    problems = builder.refusal_problems(overrides, committed["rows"])
    assert not problems, (
        "Refusal strings and the matrix disagree. A new refusal needs an entry "
        "under refusals in parity/overrides.yaml (the rows and platforms it "
        "refuses -- not works in the matrix -- or guard: why it is no platform "
        "refusal):\n  " + "\n  ".join(problems)
    )


def test_e_a_command_the_agent_hides_is_never_works(committed, handlers):
    """Where every variant of a platform suppresses a command for a reason
    that is not the host's state, the server will not offer it: the matrix
    must not say works."""
    cells = {row["id"]: row["cells"] for row in committed["rows"]}
    found = probe.probe_all(handlers)
    wrong = []
    for plat in probe.PLATFORMS:
        per_variant = found[plat.key]
        for command in handlers:
            reasons = [per_variant[v.name].get(command) for v in plat.variants]
            hidden = all(
                r and (r not in probe.HOST_STATE_REASONS or plat.sandbox)
                for r in reasons
            )
            if hidden and cells[command][plat.key] == builder.WORKS:
                wrong.append(f"{command} on {plat.key} ({reasons})")
    assert not wrong, "Hidden by the agent but works in the matrix: " + ", ".join(wrong)


def test_e_an_unreviewed_refusal_fails(monkeypatch, overrides, committed):
    real = inventory.refusal_sites()
    fake = dict(real, **{"operations/new.py::Not supported on NetBSD yet": [1]})
    monkeypatch.setattr(inventory, "refusal_sites", lambda: fake)
    problems = builder.refusal_problems(overrides, committed["rows"])
    assert any("unreviewed refusal" in p and "new.py" in p for p in problems)


def test_e_a_refusal_under_works_fails(overrides, committed):
    over = dict(overrides)
    over["refusals"] = dict(overrides["refusals"])
    key = "operations/user_account_operations.py::Unsupported platform: %s"
    over["refusals"][key] = {"rows": ["create_host_user"], "platforms": ["alpine"]}
    problems = builder.refusal_problems(over, committed["rows"])
    assert any("create_host_user on alpine" in p for p in problems)


def test_e_an_override_cannot_turn_a_hidden_command_into_works(overrides, handlers):
    over = dict(overrides)
    over["cells"] = list(overrides["cells"]) + [{
        "rows": ["initialize_bhyve"], "platforms": ["freebsd"], "state": "works",
        "comment": "test",
    }]  # fmt: skip
    with pytest.raises(builder.MatrixError, match="initialize_bhyve on freebsd"):
        builder.build(over, handlers)


def test_a_new_ungrouped_handler_fails_the_build(overrides, handlers):
    extended = dict(handlers, brand_new_command=lambda params: None)
    with pytest.raises(
        builder.MatrixError, match="brand_new_command: no feature group"
    ):
        builder.build(overrides, extended)


def test_c_a_gap_without_a_reason_fails(overrides, handlers):
    over = dict(overrides)
    over["cells"] = list(overrides["cells"]) + [{
        "rows": ["execute_shell"], "platforms": ["alpine"], "state": "gap",
        "reason": "no_such_reason", "audit": "X1", "comment": "test",
    }]  # fmt: skip
    with pytest.raises(
        builder.MatrixError, match="execute_shell on alpine: gap without a reason"
    ):
        builder.build(over, handlers)


# --- what the matrix must keep saying ------------------------------------------


def test_known_platform_limits_are_not_applicable_not_gaps(committed):
    cells = {row["id"]: row["cells"] for row in committed["rows"]}
    assert cells["os_release_upgrade"]["arch"]["reason"] == "rolling_release"
    assert cells["os_release_upgrade"]["arch"]["state"] == builder.NA
    assert cells["initialize_bhyve"]["debian_ubuntu"]["state"] == builder.NA
    assert cells["ubuntu_pro_attach"]["rhel"]["reason"] == "ubuntu_pro_only"


def test_the_sandboxes_offer_no_changes(committed):
    cells = {row["id"]: row["cells"] for row in committed["rows"]}
    for command in (
        "install_package",
        "reboot_system",
        "create_host_user",
        "execute_shell",
    ):
        for plat in ("snap", "flatpak"):
            assert cells[command][plat] == {"state": builder.NA, "reason": "sandboxed"}


def test_the_sandboxes_are_reporting_only_builds(committed):
    """One reason, pointing at the native package, and no gaps: reads that
    would see the sandbox are not applicable there either."""
    assert "native package" in committed["reasons"]["sandboxed"]
    for row in committed["rows"]:
        for plat in ("snap", "flatpak"):
            cell = row["cells"][plat]
            state = cell if isinstance(cell, str) else cell["state"]
            assert state in ("works", builder.NA), (row["id"], plat)
    cells = {row["id"]: row["cells"] for row in committed["rows"]}
    assert cells["check_updates"]["snap"]["reason"] == "sandboxed"
    assert cells["software_inventory"]["flatpak"]["reason"] == "sandboxed"


def test_totals_count_every_cell(committed):
    counts = builder.totals(committed)
    for plat, count in counts.items():
        assert sum(count.values()) == len(committed["rows"]), plat
