# Copyright (c) 2024-2027 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Developer ID signing and notarization of the macOS .pkg (ROADMAP 28.17).

The same file in sysmanage and sysmanage-agent.  The macOS package job of
build-and-release.yml signs only when all seven Apple secrets are set; with
none it builds unsigned, as before, and says so in the log and the release
notes.  scripts/macos-sign.sh does the work; here it runs against stub
codesign / productsign / xcrun / pkgutil / spctl / security commands, so the
logic is checked on Linux.  Only a real tag run proves Apple accepts it.
"""

import base64
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github" / "workflows" / "build-and-release.yml"
SCRIPT = ROOT / "scripts" / "macos-sign.sh"
MACOS_JOB = {"sysmanage": "build-macos-pkg", "sysmanage-agent": "build-macos"}
SECRETS = (
    "APPLE_TEAM_ID",
    "APPLE_DEVID_APP_P12",
    "APPLE_DEVID_INSTALLER_P12",
    "APPLE_P12_PASSWORD",
    "APPLE_NOTARY_KEY_P8",
    "APPLE_NOTARY_KEY_ID",
    "APPLE_NOTARY_ISSUER_ID",
)
TEAM = "M2M9W5M6KG"
SIGNED = "steps.apple.outputs.sign == 'true'"
MACHO = bytes.fromhex("cffaedfe07000001")

needs_bash = pytest.mark.skipif(
    sys.platform == "win32" or shutil.which("bash") is None,
    reason="the signing script is bash, run on the macOS runner",
)


# ---------------------------------------------------------------- workflow


def _jobs():
    return yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))["jobs"]


def _macos():
    jobs = _jobs()
    names = [j for j in MACOS_JOB.values() if j in jobs]
    assert len(names) == 1, f"expected one macOS package job, found {names}"
    return jobs, names[0]


def _step_index(steps, needle):
    hits = [i for i, s in enumerate(steps) if needle in s.get("run", "")]
    assert len(hits) == 1, f"expected one step running {needle!r}, found {hits}"
    return hits[0]


def test_every_attempt_signs_the_same_way():
    jobs, first = _macos()
    for job in (first, f"{first}-retry1", f"{first}-retry2"):
        assert jobs[job]["environment"] == "release", job
        assert jobs[job]["steps"] == jobs[first]["steps"], job
        assert jobs[job]["timeout-minutes"] == jobs[first]["timeout-minutes"], job


def test_the_retry_anchors_are_intact():
    text = WORKFLOW.read_text(encoding="utf-8")
    assert text.count("steps: &macos-package-steps\n") == 1
    assert text.count("steps: *macos-package-steps\n") == 2
    assert text.count("steps: &macos-package-steps-runner-check\n") == 1
    assert text.count("steps: *macos-package-steps-runner-check\n") == 1


def test_the_secrets_reach_only_the_steps_that_need_them():
    jobs, first = _macos()
    job = jobs[first]
    assert "secrets." not in yaml.safe_dump(job.get("env", {}))
    check = next(s for s in job["steps"] if s.get("id") == "apple")
    assert check["run"].strip() == "bash scripts/macos-sign.sh check-secrets"
    assert "if" not in check
    assert sorted(check["env"]) == sorted(SECRETS)
    for step in job["steps"]:
        assert "secrets." not in step.get("run", ""), step["name"]
        uses_secret = "secrets.APPLE_" in yaml.safe_dump(step.get("env", {}))
        if uses_secret and step is not check:
            assert step.get("if") == SIGNED, step["name"]
        for name, value in step.get("env", {}).items():
            if "secrets." in str(value):
                assert value == "${{ secrets.%s }}" % name, step["name"]


def test_signing_runs_in_order_and_before_the_checksums():
    jobs, first = _macos()
    steps = jobs[first]["steps"]
    order = [
        _step_index(steps, "macos-sign.sh check-secrets"),
        _step_index(steps, "macos-sign.sh keychain"),
        _step_index(steps, "make installer"),
        _step_index(steps, "macos-sign.sh pkg"),
        _step_index(steps, "macos-sign.sh notarize"),
        _step_index(steps, "macos-sign.sh verify"),
        _step_index(steps, "macos-sign.sh notes"),
        _step_index(steps, "shasum -a 256"),
    ]
    assert order == sorted(order), order
    for i in order[1:2] + order[3:6]:
        assert steps[i].get("if") == SIGNED, steps[i]["name"]
    notes = steps[order[6]]
    assert "if" not in notes
    assert "installer/dist/macos-signing.md" in notes["run"]


def test_the_keychain_is_deleted_at_the_end():
    jobs, first = _macos()
    steps = jobs[first]["steps"]
    last = steps[-1]
    assert last["run"].strip() == "bash scripts/macos-sign.sh cleanup"
    assert last["if"] == f"always() && {SIGNED}"
    upload = next(s for s in steps if "upload-artifact" in s.get("uses", ""))
    assert "installer/dist/macos-signing.md" in upload["with"]["path"]


def test_the_release_notes_say_whether_it_is_signed():
    release = _jobs()["release"]
    # The step that ADDS the paragraph to the notes; the macOS leave-out step
    # also mentions the file (it appends a line for a Linux-built package).
    step = next(
        s
        for s in release["steps"]
        if "macos-signing.md" in s.get("run", "")
        and ">> release_notes.md" in s.get("run", "")
    )
    run = step["run"]
    assert "-macos-pkg/macos-signing.md" in run
    assert ">> release_notes.md" in run
    assert "not signed or notarized" in run
    names = [s.get("name") for s in release["steps"]]
    assert names.index(step["name"]) < names.index(
        "Attest build provenance for the release files"
    )


def test_the_makefile_codesigns_the_payload_before_pkgbuild():
    text = (ROOT / "Makefile").read_text(encoding="utf-8")
    for match in re.finditer(r"pkgbuild --root \"\$\$(PAYLOAD_DIR|PAYLOAD)\"", text):
        before = text[: match.start()].rsplit("pkgbuild --root", 1)[-1]
        assert f'scripts/macos-sign.sh payload "$${match.group(1)}"' in before


# ---------------------------------------------------------------- script

STUBS = {
    "codesign": r"""
echo "codesign $*" >> "$STUB_LOG"
for last; do :; done
case "$1" in
  --verify) exit 0 ;;
  -dvv)
    flags="0x10000(runtime)"; [ -n "${STUB_NO_RUNTIME:-}" ] && flags="0x0(none)"
    printf 'Executable=%s\nCodeDirectory v=20500 size=9 flags=%s hashes=1\nTimestamp=Dec 23, 2026\nTeamIdentifier=%s\n' \
      "$last" "$flags" "${STUB_TEAM:-M2M9W5M6KG}" >&2
    case "$last" in
      */python/bin/python3*) echo "Identifier=${STUB_PY_ID:-org.sysmanage.agent.python}" >&2 ;;
      *) echo "Identifier=$(basename "$last")" >&2 ;;
    esac
    exit 0 ;;
esac
[ -z "${STUB_CODESIGN_FAIL:-}" ]
""",
    "productsign": r"""
echo "productsign $*" >> "$STUB_LOG"
n=$#; in=$(eval echo "\${$((n - 1))}"); out=$(eval echo "\${$n}")
cp "$in" "$out"
""",
    "pkgutil": r"""
echo "pkgutil $*" >> "$STUB_LOG"
case "$1" in
  --check-signature)
    printf 'Package "%s":\n   Status: signed by a developer certificate issued by Apple for distribution\n' "$2"
    printf '   Signed with a trusted timestamp on: 2026-12-23\n   Certificate Chain:\n'
    printf '    1. Developer ID Installer: BCE Associates, Inc. (%s)\n' "${STUB_PKG_TEAM:-M2M9W5M6KG}" ;;
  --expand-full)
    mkdir -p "$3/component.pkg/Payload/bin"
    printf '\317\372\355\376\007\000\000\001' > "$3/component.pkg/Payload/bin/tool" ;;
esac
""",
    "spctl": r"""
echo "spctl $*" >> "$STUB_LOG"
for last; do :; done
printf '%s: accepted\nsource=%s\n' "$last" "${STUB_SPCTL_SOURCE:-Notarized Developer ID}"
""",
    "xcrun": r"""
echo "xcrun $*" >> "$STUB_LOG"
if [ "$1 $2" = "notarytool submit" ]; then
  while [ $# -gt 0 ]; do [ "$1" = --key ] && key=$2; shift; done
  echo "key-file $key $(grep -c 'BEGIN PRIVATE KEY' "$key")" >> "$STUB_LOG"
  printf '{"id": "abc-123", "status": "%s", "message": "done"}\n' "${STUB_NOTARY_STATUS:-Accepted}"
fi
""",
    "security": r"""
echo "security $*" >> "$STUB_LOG"
case "$1" in
  list-keychains) [ "$4" = -s ] || echo '    "/Users/runner/Library/Keychains/login.keychain-db"' ;;
  create-keychain) touch "$4" ;;
  delete-keychain) rm -f "$2" ;;
  import) cp "$2" "$STUB_LOG.$(basename "$2")" ;;
  cms)
    while [ $# -gt 0 ]; do
      case "$1" in -i) in=$2 ;; -o) out=$2 ;; -N) echo "cms-name $2" >> "$STUB_LOG" ;; esac
      shift
    done
    if [ -n "${STUB_CMS_GARBLE:-}" ]; then echo garbled > "$out"; else cp "$in" "$out"; fi ;;
  find-identity)
    echo "  1) AAAA1111 \"Developer ID Application: BCE Associates, Inc. (${STUB_ID_TEAM:-M2M9W5M6KG})\""
    [ "$3" = -p ] || echo "  2) BBBB2222 \"Developer ID Installer: BCE Associates, Inc. (${STUB_ID_TEAM:-M2M9W5M6KG})\"" ;;
esac
""",
}


@pytest.fixture(name="sh")
def fixture_sh(tmp_path):
    """Run the script with the stubs first on PATH; returns (run, log)."""
    stubs = tmp_path / "stubs"
    stubs.mkdir()
    for name, body in STUBS.items():
        (stubs / name).write_text("#!/usr/bin/env bash\n" + body, encoding="utf-8")
        (stubs / name).chmod(0o755)
    work = tmp_path / "work"
    work.mkdir()
    log = tmp_path / "stub.log"
    log.write_text("", encoding="utf-8")

    def run(*args, **env):
        full = {
            "PATH": f"{stubs}{os.pathsep}{os.environ['PATH']}",
            "RUNNER_TEMP": str(work),
            "STUB_LOG": str(log),
            "PYTHON": sys.executable,
            "GITHUB_ACTIONS": "true",
            "GITHUB_OUTPUT": str(tmp_path / "output"),
            "GITHUB_ENV": str(tmp_path / "env"),
        }
        full.update(env)
        return subprocess.run(
            ["bash", str(SCRIPT), *args],
            env=full,
            capture_output=True,
            text=True,
            check=False,
            timeout=60,
        )

    return run, log, tmp_path


def _all_secrets():
    return {
        "APPLE_TEAM_ID": TEAM,
        "APPLE_DEVID_APP_P12": base64.b64encode(b"app-p12-bytes").decode(),
        "APPLE_DEVID_INSTALLER_P12": base64.b64encode(b"inst-p12-bytes").decode(),
        "APPLE_P12_PASSWORD": "pw-s3cret",
        "APPLE_NOTARY_KEY_P8": "-----BEGIN PRIVATE KEY-----\nMIGT\n-----END PRIVATE KEY-----",
        "APPLE_NOTARY_KEY_ID": "KEY1234567",
        "APPLE_NOTARY_ISSUER_ID": "69a6de7e-0000-0000-0000-000000000000",
    }


def _read(path):
    return path.read_text(encoding="utf-8") if path.exists() else ""


@needs_bash
def test_no_secrets_builds_unsigned_and_says_so(sh):
    run, _, tmp = sh
    result = run("check-secrets")
    assert result.returncode == 0, result.stderr
    assert _read(tmp / "output") == "sign=false\n"
    assert "::warning::The macOS package is NOT signed or notarized" in result.stdout


@needs_bash
def test_all_secrets_sign(sh):
    run, _, tmp = sh
    secrets = _all_secrets()
    result = run("check-secrets", **secrets)
    assert result.returncode == 0, result.stderr
    assert _read(tmp / "output") == "sign=true\n"
    for value in secrets.values():
        assert value not in result.stdout + result.stderr


@needs_bash
@pytest.mark.parametrize("missing", SECRETS)
def test_some_secrets_fail_the_job(sh, missing):
    run, _, tmp = sh
    secrets = _all_secrets()
    del secrets[missing]
    result = run("check-secrets", **secrets)
    assert result.returncode == 1
    assert f"missing: {missing};" in result.stderr
    assert "Settings > Environments > release" in result.stderr
    assert _read(tmp / "output") == ""


@needs_bash
def test_a_bad_team_id_fails(sh):
    run, _, _ = sh
    result = run("check-secrets", **{**_all_secrets(), "APPLE_TEAM_ID": "m2m9w5m6kg\n"})
    assert result.returncode == 1
    assert "10-character Team ID" in result.stderr


def _payload(root):
    """Mach-O files (thin, fat, inside a bundle) among things that are not."""
    (root / "bin").mkdir(parents=True)
    (root / "bin" / "tool").write_bytes(MACHO)
    (root / "lib" / "deep" / "er" / "est").mkdir(parents=True)
    (root / "lib" / "deep" / "er" / "est" / "x.so").write_bytes(
        bytes.fromhex("cafebabe00000002")
    )
    app = root / "Thing.app" / "Contents" / "MacOS"
    app.mkdir(parents=True)
    (app / "Thing").write_bytes(MACHO)
    (root / "Foo.class").write_bytes(bytes.fromhex("cafebabe00000041"))
    (root / "main.py").write_text("print('hi')\n", encoding="utf-8")
    (root / "short").write_bytes(b"\xca\xfe")


@needs_bash
def test_payload_without_an_identity_only_lists(sh):
    run, log, tmp = sh
    _payload(tmp / "payload")
    result = run("payload", str(tmp / "payload"))
    assert result.returncode == 0, result.stderr
    assert "4 Mach-O file(s)" in result.stdout
    assert "Foo.class" not in result.stdout and "main.py" not in result.stdout
    assert "codesign" not in _read(log)


@needs_bash
def test_payload_is_signed_inside_out_with_the_hardened_runtime(sh):
    run, log, tmp = sh
    root = tmp / "payload"
    _payload(root)
    result = run(
        "payload", str(root), MACOS_CODESIGN_IDENTITY="AAAA1111", MACOS_TEAM_ID=TEAM
    )
    assert result.returncode == 0, result.stderr
    signs = [line for line in _read(log).splitlines() if "--sign AAAA1111" in line]
    targets = [line.rsplit(" ", 1)[1] for line in signs]
    assert len(targets) == 4
    for line in signs:
        assert "--force --options runtime --timestamp" in line
    assert targets[0].endswith("lib/deep/er/est/x.so")
    bundle = targets.index(str(root / "Thing.app"))
    assert targets.index(str(root / "Thing.app/Contents/MacOS/Thing")) < bundle
    assert _read(log).count("codesign -dvv") == 4


@needs_bash
@pytest.mark.parametrize(
    "env, why",
    [
        ({"STUB_NO_RUNTIME": "1"}, "without the hardened runtime"),
        ({"STUB_TEAM": "OTHERTEAM1"}, "not signed by Team ID"),
        ({"STUB_CODESIGN_FAIL": "1"}, ""),
    ],
)
def test_a_bad_signature_fails_the_payload(sh, env, why):
    run, _, tmp = sh
    _payload(tmp / "payload")
    result = run(
        "payload",
        str(tmp / "payload"),
        MACOS_CODESIGN_IDENTITY="AAAA1111",
        MACOS_TEAM_ID=TEAM,
        **env,
    )
    assert result.returncode != 0
    assert why in result.stderr


@needs_bash
def test_pkg_is_productsigned_in_place(sh):
    run, log, tmp = sh
    pkg = tmp / "a.pkg"
    pkg.write_bytes(b"xar!")
    result = run(
        "pkg", str(pkg), MACOS_INSTALLER_IDENTITY="BBBB2222", MACOS_TEAM_ID=TEAM
    )
    assert result.returncode == 0, result.stderr
    assert "productsign --sign BBBB2222 --timestamp" in _read(log)
    assert pkg.read_bytes() == b"xar!"
    assert not list((tmp / "work").glob("*.pkg"))
    wrong = run(
        "pkg",
        str(pkg),
        MACOS_INSTALLER_IDENTITY="BBBB2222",
        MACOS_TEAM_ID=TEAM,
        STUB_PKG_TEAM="OTHERTEAM1",
    )
    assert wrong.returncode == 1
    assert "Developer ID Installer certificate of Team ID" in wrong.stderr
    assert run("pkg", str(pkg), MACOS_TEAM_ID=TEAM).returncode == 1


@needs_bash
@pytest.mark.parametrize("encoded", [False, True])
def test_notarize_submits_waits_and_staples(sh, encoded):
    run, log, tmp = sh
    pkg = tmp / "a.pkg"
    pkg.write_bytes(b"xar!")
    secrets = _all_secrets()
    if encoded:
        secrets["APPLE_NOTARY_KEY_P8"] = base64.b64encode(
            secrets["APPLE_NOTARY_KEY_P8"].encode()
        ).decode()
    result = run("notarize", str(pkg), **secrets)
    assert result.returncode == 0, result.stderr
    text = _read(log)
    assert (
        "notarytool submit" in text
        and "--wait" in text
        and "--key-id KEY1234567" in text
    )
    key_line = next(line for line in text.splitlines() if line.startswith("key-file "))
    assert key_line.endswith(" 1")
    assert not Path(key_line.split()[1]).exists()
    assert (
        f"xcrun stapler staple {pkg}" in text
        and f"xcrun stapler validate {pkg}" in text
    )
    assert secrets["APPLE_NOTARY_KEY_P8"] not in result.stdout + result.stderr


@needs_bash
def test_a_rejected_notarization_fails_with_its_log(sh):
    run, log, tmp = sh
    pkg = tmp / "a.pkg"
    pkg.write_bytes(b"xar!")
    result = run("notarize", str(pkg), STUB_NOTARY_STATUS="Invalid", **_all_secrets())
    assert result.returncode == 1
    assert "did not notarize" in result.stderr
    assert "notarytool log abc-123" in _read(log)
    assert "stapler staple" not in _read(log)


@needs_bash
def test_verify_checks_pkg_gatekeeper_and_every_macho(sh):
    run, log, tmp = sh
    pkg = tmp / "a.pkg"
    pkg.write_bytes(b"xar!")
    result = run("verify", str(pkg), MACOS_TEAM_ID=TEAM)
    assert result.returncode == 0, result.stderr
    text = _read(log)
    for want in (
        "pkgutil --check-signature",
        "stapler validate",
        "spctl --assess --type install",
        "pkgutil --expand-full",
    ):
        assert want in text
    assert "Payload/bin/tool" in text
    bad = run(
        "verify",
        str(pkg),
        MACOS_TEAM_ID=TEAM,
        STUB_SPCTL_SOURCE="Unnotarized Developer ID",
    )
    assert bad.returncode == 1 and "not see" in bad.stderr


@needs_bash
def test_keychain_imports_both_certificates_and_cleanup_deletes_it(sh):
    run, log, tmp = sh
    secrets = _all_secrets()
    result = run("keychain", **secrets)
    assert result.returncode == 0, result.stderr
    env = _read(tmp / "env")
    assert "MACOS_CODESIGN_IDENTITY=AAAA1111\n" in env
    assert "MACOS_INSTALLER_IDENTITY=BBBB2222\n" in env
    keychain = tmp / "work" / "sysmanage-signing.keychain-db"
    assert f"MACOS_SIGNING_KEYCHAIN={keychain}\n" in env
    for value in secrets.values():
        if value != TEAM:
            assert value not in env and value not in result.stdout
    assert (tmp / "stub.log.app.p12").read_bytes() == b"app-p12-bytes"
    assert (tmp / "stub.log.installer.p12").read_bytes() == b"inst-p12-bytes"
    assert not list((tmp / "work").glob("sysmanage-p12.*"))
    assert "::add-mask::" in result.stdout
    assert keychain.exists()
    done = run("cleanup")
    assert done.returncode == 0, done.stderr
    assert not keychain.exists()
    assert "login.keychain-db" in _read(log).splitlines()[-2]


@needs_bash
def test_keychain_without_the_teams_identity_fails(sh):
    run, _, _ = sh
    result = run("keychain", STUB_ID_TEAM="OTHERTEAM1", **_all_secrets())
    assert result.returncode == 1
    assert "export that certificate with its private key" in result.stderr


@needs_bash
def test_notes(sh):
    run, _, _ = sh
    signed = run("notes", "signed", "installer/dist/x-1-macos.pkg", MACOS_TEAM_ID=TEAM)
    assert signed.returncode == 0
    assert (
        "`x-1-macos.pkg` is signed with the Developer ID of BCE Associates, Inc."
        in signed.stdout
    )
    assert "notarized by Apple" in signed.stdout and "not signed" not in signed.stdout
    unsigned = run("notes", "unsigned", "x-1-macos.pkg")
    assert unsigned.returncode == 0
    assert "**`x-1-macos.pkg` is not signed or notarized by Apple.**" in unsigned.stdout
    assert run("notes", "maybe", "x").returncode == 1


# ------------------------------------------- the agent's bundled Python (28.17)

PY_REL = "opt/sysmanage-agent/python-dist/aarch64-apple-darwin/python"


def _python_payload(root):
    """A payload with the bundled interpreter, its link and a dylib."""
    bindir = root / PY_REL / "bin"
    bindir.mkdir(parents=True)
    (bindir / "python3.12").write_bytes(MACHO)
    (bindir / "python3").symlink_to("python3.12")
    libdir = root / PY_REL / "lib"
    libdir.mkdir()
    (libdir / "libpython3.12.dylib").write_bytes(MACHO)


@needs_bash
def test_the_agent_python_is_signed_under_its_fixed_identifier(sh, tmp_path):
    run, log, tmp = sh
    root = tmp / "payload"
    _python_payload(root)
    signing = tmp_path / "signing"
    signing.mkdir()
    (signing / "python.entitlements").write_text("<plist/>", encoding="utf-8")
    result = run(
        "payload",
        str(root),
        MACOS_CODESIGN_IDENTITY="AAAA1111",
        MACOS_TEAM_ID=TEAM,
        MACOS_SIGNING_DIR=str(signing),
    )
    assert result.returncode == 0, result.stderr
    signs = [line for line in _read(log).splitlines() if "--sign AAAA1111" in line]
    assert len(signs) == 2  # the link is not signed, its target is
    python = next(line for line in signs if line.endswith("bin/python3.12"))
    assert "--options runtime --timestamp" in python
    assert f"--entitlements {signing}/python.entitlements" in python
    assert "--identifier org.sysmanage.agent.python" in python
    dylib = next(line for line in signs if line.endswith("libpython3.12.dylib"))
    assert "--identifier" not in dylib and "--entitlements" not in dylib
    assert "(as org.sysmanage.agent.python)" in result.stdout


@needs_bash
def test_the_agent_python_under_another_identifier_fails(sh, tmp_path):
    run, _, tmp = sh
    _python_payload(tmp / "payload")
    signing = tmp_path / "signing"
    signing.mkdir()
    (signing / "python.entitlements").write_text("<plist/>", encoding="utf-8")
    result = run(
        "payload",
        str(tmp / "payload"),
        MACOS_CODESIGN_IDENTITY="AAAA1111",
        MACOS_TEAM_ID=TEAM,
        MACOS_SIGNING_DIR=str(signing),
        STUB_PY_ID="python3.12",
    )
    assert result.returncode != 0
    assert "not signed under the identifier org.sysmanage.agent.python" in result.stderr


@needs_bash
def test_the_agent_python_without_its_entitlements_fails(sh, tmp_path):
    run, log, tmp = sh
    _python_payload(tmp / "payload")
    result = run(
        "payload",
        str(tmp / "payload"),
        MACOS_CODESIGN_IDENTITY="AAAA1111",
        MACOS_TEAM_ID=TEAM,
        MACOS_SIGNING_DIR=str(tmp_path / "nowhere"),
    )
    assert result.returncode != 0
    assert "which is missing" in result.stderr
    assert "python3.12" not in " ".join(
        line for line in _read(log).splitlines() if "--sign" in line
    )


def test_the_entitlements_are_minimal():
    """Only library validation is relaxed (python.entitlements says why);
    the file exists where the agent's payload is built."""
    plist = ROOT / "installer" / "macos-signing" / "python.entitlements"
    if not (ROOT / "installer" / "macos-python").is_dir():
        pytest.skip("only the agent package bundles a Python")
    import plistlib  # pylint: disable=import-outside-toplevel

    assert plistlib.loads(plist.read_bytes()) == {
        "com.apple.security.cs.disable-library-validation": True
    }


def test_the_makefile_stages_the_python_before_signing_the_payload():
    text = (ROOT / "Makefile").read_text(encoding="utf-8")
    if "install-python-macos.sh --stage" not in text:
        pytest.skip("only the agent package bundles a Python")
    stage = text.index("install-python-macos.sh --stage")
    assert (
        '"$$PAYLOAD_DIR/opt/sysmanage-agent/python-dist"' in text[stage : stage + 120]
    )
    assert stage < text.index('scripts/macos-sign.sh payload "$$PAYLOAD_DIR"', stage)


# ------------------------------------------------------ profile signing (28.17)


@needs_bash
def test_profile_is_signed_with_the_application_certificate(sh):
    run, log, tmp = sh
    unsigned = tmp / "p.mobileconfig"
    unsigned.write_text("<plist>profile</plist>\n", encoding="utf-8")
    signed = tmp / "p-signed.mobileconfig"
    result = run(
        "profile",
        str(unsigned),
        str(signed),
        MACOS_CODESIGN_IDENTITY="AAAA1111",
        MACOS_TEAM_ID=TEAM,
    )
    assert result.returncode == 0, result.stderr
    text = _read(log)
    assert "security cms -S -G -H SHA256" in text
    assert f"cms-name Developer ID Application: BCE Associates, Inc. ({TEAM})" in text
    assert signed.exists()
    assert not list((tmp / "work").glob("sysmanage-profile-*"))


@needs_bash
def test_profile_signing_fails_when_the_result_does_not_decode_to_it(sh):
    run, _, tmp = sh
    unsigned = tmp / "p.mobileconfig"
    unsigned.write_text("<plist>profile</plist>\n", encoding="utf-8")
    result = run(
        "profile",
        str(unsigned),
        str(tmp / "out"),
        MACOS_CODESIGN_IDENTITY="AAAA1111",
        MACOS_TEAM_ID=TEAM,
        STUB_CMS_GARBLE="1",
    )
    assert result.returncode == 1
    assert "does not hold" in result.stderr
    assert (
        run("profile", str(unsigned), str(tmp / "o2"), MACOS_TEAM_ID=TEAM).returncode
        == 1
    )
