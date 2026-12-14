# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""scripts/obs_build_status.py: OBS's reason for a failed repository is
printed, and the missing package is named (deploy-obs wait step)."""

import importlib.util
import io
from pathlib import Path

_SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "obs_build_status.py"
_SPEC = importlib.util.spec_from_file_location("obs_build_status", _SCRIPT)
MOD = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(MOD)

# Shape of https://api.opensuse.org/public/build/home:bryaneverly/_result
# as read on 2026-12-14.
RESULT = """<resultlist state="x">
  <result project="home:bryaneverly" repository="openEuler_24.03" arch="x86_64"
          code="published" state="published">
    <status package="PKG" code="unresolvable">
      <details>nothing provides python311-devel, nothing provides systemd-rpm-macros</details>
    </status>
  </result>
  <result project="home:bryaneverly" repository="15.7" arch="aarch64"
          code="published" state="published">
    <status package="PKG" code="unresolvable">
      <details>nothing provides libexpat1 &gt;= 2.8.5 needed by python311-base, (got version 2.6.4-150700.1.4)</details>
    </status>
  </result>
  <result project="home:bryaneverly" repository="openSUSE_Tumbleweed" arch="x86_64"
          code="published" state="published">
    <status package="PKG" code="failed"/>
  </result>
  <result project="home:bryaneverly" repository="16.0" arch="x86_64"
          code="published" state="published">
    <status package="PKG" code="succeeded"/>
  </result>
</resultlist>"""


def test_parse_results_reads_state_and_details():
    rows = MOD.parse_results(RESULT, "PKG")
    assert ("16.0", "x86_64", "succeeded", "") in rows
    assert rows[0][:3] == ("openEuler_24.03", "x86_64", "unresolvable")
    assert "systemd-rpm-macros" in rows[0][3]
    assert not MOD.parse_results(RESULT, "other")


def test_missing_names_splits_direct_from_pulled_in():
    euler = "nothing provides python311-devel, nothing provides systemd-rpm-macros"
    assert MOD.missing_names(euler) == ["python311-devel", "systemd-rpm-macros"]
    sle = (
        "nothing provides libexpat1 >= 2.8.5 needed by python311-base, (got version 2), "
        "nothing provides libexpat1 >= 2.8.5 needed by python3-base, (got version 2)"
    )
    assert MOD.missing_names(sle) == ["libexpat1 >= 2.8.5"]
    assert MOD.missing_names(sle, indirect=False) == []
    assert MOD.missing_names(sle, indirect=True) == ["libexpat1 >= 2.8.5"]


def test_explain_names_the_spec_or_the_repository():
    assert "which the spec asks for" in MOD.explain(
        "unresolvable", "nothing provides systemd-rpm-macros"
    )
    assert "repository is incomplete" in MOD.explain(
        "unresolvable", "nothing provides libexpat1 needed by python311-base"
    )
    assert "build log" in MOD.explain("failed", "")


def test_github_report_annotates_each_failure_and_sums_up():
    out = io.StringIO()
    count = MOD.report(MOD.parse_results(RESULT, "PKG"), "PKG", github=True, out=out)
    assert count == 3
    lines = out.getvalue().splitlines()
    assert lines[0].startswith(
        "::error title=OBS PKG openEuler_24.03/x86_64 unresolvable::"
    )
    assert "systemd-rpm-macros" in lines[0]
    assert lines[-1].startswith("::error title=OBS PKG build failed::")
    assert "python311-devel, systemd-rpm-macros, libexpat1 >= 2.8.5" in lines[-1]
    assert "openSUSE_Tumbleweed/x86_64 failed" in lines[-1]


def test_main_exit_codes(tmp_path, capsys):
    good = tmp_path / "good.xml"
    good.write_text(
        RESULT.replace("unresolvable", "succeeded").replace('"failed"', '"succeeded"')
    )
    assert MOD.main(["--package", "PKG", "--xml", str(good)]) == 0
    bad = tmp_path / "bad.xml"
    bad.write_text(RESULT)
    assert MOD.main(["--package", "PKG", "--xml", str(bad), "--github"]) == 1
    assert "nothing provides systemd-rpm-macros" in capsys.readouterr().out
    junk = tmp_path / "junk.xml"
    junk.write_text("<html>login</html")
    assert MOD.main(["--package", "PKG", "--xml", str(junk)]) == 2
    assert MOD.main(["--package", "PKG", "--xml", str(tmp_path / "missing.xml")]) == 2
    empty = tmp_path / "empty.xml"
    empty.write_text("<resultlist/>")
    assert MOD.main(["--package", "PKG", "--xml", str(empty)]) == 2


def test_deploy_obs_wait_step_uses_the_helper():
    workflow = (
        Path(__file__).resolve().parent.parent
        / ".github"
        / "workflows"
        / "build-and-release.yml"
    ).read_text(encoding="utf-8")
    start = workflow.index("- name: Wait for OBS build results")
    step = workflow[start : workflow.index("\n  deploy-", start)]
    assert "/_result?package=" in step
    assert "scripts/obs_build_status.py" in step
    assert "--github" in step
    assert "osc remotebuildlog" in step  # failed builds still show their log
