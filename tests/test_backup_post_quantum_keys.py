# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Post-quantum backup keys (restate 5.1, ML-KEM-1024 + X448): the agent
reports that its restate can seal to them, takes one as the key a
repository is encrypted to, and takes the secret half for a run."""

import base64

import pytest

from src.sysmanage_agent.backup import job_validation
from src.sysmanage_agent.backup import key_files
from src.sysmanage_agent.backup import restate_contract as contract
from src.sysmanage_agent.backup.job_validation import PolicyError

PQ = {"openpgp": True, "post_quantum": "ML-KEM-1024+X448", "rekey": True}
RESTATE_51 = {"version": "5.1.0.3", "encryption": PQ,
              "grant_keys": ["repository", "rekey_to"],
              "post_quantum_marker": True}  # fmt: skip
RESTATE_50 = {"version": "5.0.0.0", "encryption": {"openpgp": True},
              "grant_keys": ["repository"]}  # fmt: skip
PROXY_51 = {"grant_keys": ["repository", "operations", "rekey_to"],
            "post_quantum_marker": True}  # fmt: skip
PROXY_50 = {"grant_keys": ["repository", "operations"]}


def _public(key_bytes=1624, key_id="C7C3941A98BB3B8A"):
    body = base64.b64encode(bytes(range(256)) * 6 + bytes(key_bytes - 1536)).decode()
    return (f"restate-public-key 1\nkem ML-KEM-1024+X448\nid {key_id}\n"
            f"key {body}\n")  # fmt: skip


SECRET = ("restate-secret-key 1\nkem ML-KEM-1024+X448\nid C7C3941A98BB3B8A\n"
          "seed " + base64.b64encode(bytes(120)).decode() + "\n")  # fmt: skip


def test_a_host_with_restate_5_1_says_it_seals_to_post_quantum_keys():
    assert contract.POST_QUANTUM_KEYS in contract.host_abilities(RESTATE_51)
    assert contract.POST_QUANTUM_KEYS not in contract.host_abilities(RESTATE_50)
    assert contract.POST_QUANTUM_KEYS not in contract.host_abilities(None)


def test_a_storage_host_needs_its_proxy_at_5_1_too():
    found = contract.storage_abilities(contract.with_proxy(RESTATE_51, PROXY_51))
    assert contract.POST_QUANTUM_KEYS in found
    # An older proxy answers 422 to a post-quantum pack.
    found = contract.storage_abilities(contract.with_proxy(RESTATE_51, PROXY_50))
    assert contract.POST_QUANTUM_KEYS not in found
    # No proxy at all: restate's own grant keys say 5.1.
    found = contract.storage_abilities(contract.with_proxy(RESTATE_51, None))
    assert contract.POST_QUANTUM_KEYS in found
    found = contract.storage_abilities(contract.with_proxy(RESTATE_50, PROXY_51))
    assert contract.POST_QUANTUM_KEYS not in found


def test_seals_post_quantum_reads_the_encryption_member():
    assert contract.seals_post_quantum({"encryption": PQ})
    assert not contract.seals_post_quantum({"encryption": {"post_quantum": ""}})
    assert not contract.seals_post_quantum({"encryption": "yes"})
    assert not contract.seals_post_quantum({})


def test_a_post_quantum_public_key_is_taken_as_the_encryption_key():
    checked = job_validation.check_key(_public())
    assert checked.startswith("restate-public-key 1\n") and checked.endswith("\n")


@pytest.mark.parametrize(
    "text",
    [
        _public(key_bytes=1623),
        _public(key_id="c7c3941a98bb3b8a"),
        _public().replace("ML-KEM-1024+X448", "ML-KEM-768+X25519"),
        SECRET,
        _public() + "seed AAAA\n",
    ],
)
def test_anything_else_that_looks_like_one_is_refused(text):
    with pytest.raises(PolicyError):
        job_validation.check_key(text)


def test_a_post_quantum_key_is_never_a_trusted_signing_key():
    with pytest.raises(PolicyError):
        job_validation.check_key(_public(), "trusted_key")


def test_the_secret_half_is_taken_for_a_run():
    # nosemgrep: detected-pgp-private-key-block -- a truncated armor header as test input, no key material
    armored = "-----BEGIN PGP PRIVATE KEY BLOCK-----\nx\n"
    assert key_files.check_keys({"keys": [SECRET, armored]}) == [SECRET, armored]


@pytest.mark.parametrize("bad", [_public(), "restate-secret-key 2\n", 7])
def test_a_public_or_unknown_key_is_not_taken_as_a_secret(bad):
    with pytest.raises(key_files.KeyFetchError):
        key_files.check_keys({"keys": [bad]})


# --- the repository marker (28.18, 2026-12-23) -------------------------------
# restate up to 5.6.0.14 marks a repository post-quantum by renaming a new
# marker over the old one, which the append-only rule every prepared
# repository has forbids: each post-quantum capture through the proxy got 422.


def _without_marker(features):
    return {k: v for k, v in features.items() if k != "post_quantum_marker"}


def test_no_post_quantum_keys_until_the_proxy_marks_in_place():
    found = contract.storage_abilities(
        contract.with_proxy(RESTATE_51, _without_marker(PROXY_51))
    )
    assert contract.POST_QUANTUM_KEYS not in found


def test_no_post_quantum_keys_until_the_storage_restate_marks_in_place():
    found = contract.storage_abilities(
        contract.with_proxy(_without_marker(RESTATE_51), PROXY_51)
    )
    assert contract.POST_QUANTUM_KEYS not in found


def test_without_a_proxy_restate_answers_for_the_marker():
    no_proxy = contract.with_proxy(RESTATE_51, None)
    assert no_proxy[contract.PROXY_PQ_MARKER] is True
    old = contract.with_proxy(_without_marker(RESTATE_51), None)
    assert old[contract.PROXY_PQ_MARKER] is False
    assert contract.POST_QUANTUM_KEYS not in contract.storage_abilities(old)


def test_the_marker_must_be_said_plainly():
    assert not contract.marks_post_quantum_in_place(None)
    assert not contract.marks_post_quantum_in_place(
        {"post_quantum_marker": "yes", "proxy_post_quantum_marker": True}
    )
    assert contract.marks_post_quantum_in_place(
        {"post_quantum_marker": True, "proxy_post_quantum_marker": True}
    )
