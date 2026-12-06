# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""ML-KEM for the agent's own connections under a crypto policy (28.18)."""

from pathlib import Path

import pytest

from src.sysmanage_agent import crypto_policy

RHEL9 = (
    "CipherString = @SECLEVEL=2:kEECDH:kRSA\n"
    "Groups = *X25519:secp256r1:X448:secp521r1:secp384r1:ffdhe2048\n"
    "MinProtocol = TLSv1.2\n"
)
FEDORA = "Groups = *?X25519MLKEM768:?x25519_mlkem768/*X25519:secp256r1\n"


@pytest.fixture
def host(tmp_path, monkeypatch):
    policy = tmp_path / "opensslcnf.config"
    policy.write_text(RHEL9)
    system = tmp_path / "openssl.cnf"
    system.write_text(
        "openssl_conf = default_modules\n[ crypto_policy ]\n.include = " f"{policy}\n"
    )
    state = tmp_path / "state"
    monkeypatch.setattr(crypto_policy, "STATE_DIRS", (str(state),))
    monkeypatch.setattr(crypto_policy, "_fips", lambda: False)
    monkeypatch.setattr(crypto_policy.sys, "platform", "linux")
    return policy, system, state


def _apply(host, environ=None):
    policy, system, _state = host
    environ = {} if environ is None else environ
    execs = []
    result = crypto_policy.apply(
        environ, str(policy), (str(system),), reexec=lambda env: execs.append(dict(env))
    )
    if result == "augmented":
        assert execs and execs[0]["OPENSSL_CONF"] == environ["OPENSSL_CONF"]
    else:
        assert not execs
    return result, environ


def test_ml_kem_is_put_first_and_everything_else_is_kept(host):
    result, environ = _apply(host)
    assert result == "augmented"
    own = environ["OPENSSL_CONF"]
    config = Path(own).read_text(encoding="utf-8")
    own_policy = own.replace("openssl.cnf", "opensslcnf.config")
    assert own_policy in config and str(host[0]) not in config
    text = Path(own_policy).read_text(encoding="utf-8")
    assert "Groups = *?X25519MLKEM768/*X25519:secp256r1" in text
    assert "CipherString = @SECLEVEL=2:kEECDH:kRSA" in text
    assert "MinProtocol = TLSv1.2" in text


def test_a_policy_that_already_offers_ml_kem_is_left_alone(host):
    host[0].write_text(FEDORA)
    assert _apply(host)[0] == "already-post-quantum"


def test_fips_mode_keeps_the_policy(host, monkeypatch):
    monkeypatch.setattr(crypto_policy, "_fips", lambda: True)
    result, environ = _apply(host)
    assert result == "fips" and "OPENSSL_CONF" not in environ


def test_an_operator_config_wins(host):
    result, environ = _apply(host, {"OPENSSL_CONF": "/etc/mine.cnf"})
    assert result == "operator-config" and environ["OPENSSL_CONF"] == "/etc/mine.cnf"


def test_no_policy_or_an_unknown_layout_changes_nothing(host, tmp_path):
    _policy, system, _state = host
    assert (
        crypto_policy.apply({}, str(tmp_path / "none"), (str(system),)) == "no-policy"
    )
    system.write_text("openssl_conf = something_else\n")
    assert _apply(host)[0] == "unrecognized-config"


def test_the_classical_fips_warning_names_the_reason():
    from src.sysmanage_agent.communication import (
        tls_report,
    )  # pylint: disable=import-outside-toplevel

    class Log:
        def __init__(self):
            self.messages = []

        def warning(self, message, *args):
            self.messages.append(message % args)

        info = warning

    log = Log()
    tls_report.log(
        log, {"group": "X25519", "library": "OpenSSL 3.5.1", "policy": "fips"}
    )
    assert "FIPS" in log.messages[0]


def test_the_reexecuted_agent_loads_it_and_hides_it_from_children(host):
    _result, environ = _apply(host)
    again = dict(environ)
    assert crypto_policy.apply(again) == "augmented"
    assert "OPENSSL_CONF" not in again and crypto_policy.MARKER not in again
