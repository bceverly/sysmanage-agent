# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""This agent's own ML-DSA key and the proof it sends with /agent/auth."""

import base64
import os
import sys

import pytest

from src.security import agent_pq_key, pq_channel, signed_command

if not pq_channel.supported():
    pytest.skip("no ML-KEM / ML-DSA here", allow_module_level=True)

HOST = "0b3c6a5e-9f0e-4d43-a3a6-3f3d2a7c1e11"


def test_the_key_is_created_once_privately_and_reused(tmp_path):
    first = agent_pq_key.load_or_create(str(tmp_path))
    path = tmp_path / agent_pq_key.KEY_FILE
    if sys.platform != "win32":
        assert os.stat(path).st_mode & 0o777 == 0o600
    again = agent_pq_key.load_or_create(str(tmp_path))
    assert (
        first.public_key().public_bytes_raw() == again.public_key().public_bytes_raw()
    )


def test_the_proof_verifies_against_the_key_it_names(tmp_path):
    headers = agent_pq_key.proof_headers(str(tmp_path), HOST, now=1_800_000_000)
    public = base64.b64decode(headers[agent_pq_key.HEADER_KEY])
    signature = base64.b64decode(headers[agent_pq_key.HEADER_PROOF])
    assert headers[agent_pq_key.HEADER_TIME] == "1800000000"
    pq_channel.modules()[1].MLDSA87PublicKey.from_public_bytes(public).verify(
        signature, signed_command.auth_proof_bytes(HOST, 1_800_000_000)
    )


def test_no_proof_without_a_host_or_a_directory(tmp_path):
    assert agent_pq_key.proof_headers(str(tmp_path), None) == {}
    assert agent_pq_key.proof_headers(None, HOST) == {}


def test_a_damaged_key_file_gives_no_proof_and_is_kept(tmp_path, caplog):
    path = tmp_path / agent_pq_key.KEY_FILE
    path.write_text("not a seed")
    assert agent_pq_key.proof_headers(str(tmp_path), HOST) == {}
    assert path.read_text() == "not a seed"  # never silently replaced
    assert "identity key" in caplog.text
