# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Installer output reads as text whatever encoding the tool wrote.

x13s, 2026-12-13: msiexec's "Another program is being installed" reached
the server with a NUL between every letter -- Windows' own tools write
UTF-16, and it was read as UTF-8.
"""

from src.sysmanage_agent.backup.equip import tool_text

MESSAGE = "Another program is being installed."


def test_utf16_without_a_byte_order_mark():
    assert tool_text(MESSAGE.encode("utf-16-le")) == MESSAGE


def test_utf16_with_a_byte_order_mark():
    assert tool_text(MESSAGE.encode("utf-16")) == MESSAGE


def test_utf8_stays_utf8():
    text = "restate 5.5.0.2 installiert: fertig ✓"
    assert tool_text(text.encode("utf-8")) == text


def test_nothing_and_a_little():
    assert tool_text(b"") == ""
    assert tool_text(b"ok") == "ok"
