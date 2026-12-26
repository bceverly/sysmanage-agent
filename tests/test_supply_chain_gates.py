# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Tests for the supply-chain content gates (ROADMAP 28.28).

Covers scripts/supply_chain_tree.py (the git-free tree walk and the
allowlist), scripts/check_hidden_chars.py (Trojan Source) and
scripts/check_opaque_content.py (binaries, base64, entropy, minified).
Every non-ASCII character below is written as an escape on purpose: this
file must pass the very gate it tests.
"""

import base64
import hashlib
import importlib.util
import sys
from pathlib import Path

import pytest

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"


def _load(name):
    """Import one script from scripts/ by path."""
    sys.path.insert(0, str(SCRIPTS))
    try:
        spec = importlib.util.spec_from_file_location(name, SCRIPTS / f"{name}.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module
    finally:
        sys.path.remove(str(SCRIPTS))


tree = _load("supply_chain_tree")
hidden = _load("check_hidden_chars")
opaque = _load("check_opaque_content")


def _write(root, rel, content):
    path = Path(root) / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(content, bytes):
        path.write_bytes(content)
    else:
        path.write_text(content, encoding="utf-8")
    return path


# --------------------------------------------------------------- tree walk


class TestWalkFiles:
    def test_gitignore_rules(self, tmp_path):
        _write(tmp_path, ".gitignore", "*.log\n!keep.log\n/build/\nnode_modules/\n")
        for rel in (
            "a.py",
            "x.log",
            "keep.log",
            "build/out.txt",
            "src/build/kept.txt",
            "node_modules/pkg/index.js",
            "src/node_modules/y.js",
        ):
            _write(tmp_path, rel, "x")
        files = tree.walk_files(tmp_path)
        assert "a.py" in files
        assert "keep.log" in files
        assert "x.log" not in files
        assert "build/out.txt" not in files
        # "/build/" is anchored to the root; a nested build/ is kept.
        assert "src/build/kept.txt" in files
        assert not any("node_modules" in f for f in files)

    def test_nested_gitignore_is_scoped(self, tmp_path):
        _write(tmp_path, "sub/.gitignore", "secret.txt\n")
        _write(tmp_path, "sub/secret.txt", "x")
        _write(tmp_path, "secret.txt", "x")
        files = tree.walk_files(tmp_path)
        assert "sub/secret.txt" not in files
        assert "secret.txt" in files

    def test_double_star_and_vcs_dirs(self, tmp_path):
        _write(tmp_path, ".gitignore", "docs/**/gen\n")
        _write(tmp_path, "docs/a/b/gen", "x")
        _write(tmp_path, "docs/gen.txt", "x")
        _write(tmp_path, ".git/config", "x")
        files = tree.walk_files(tmp_path)
        assert "docs/a/b/gen" not in files
        assert "docs/gen.txt" in files
        assert not any(f.startswith(".git/") for f in files)

    def test_glob_to_regex(self):
        import re

        regex = re.compile("^" + tree.glob_to_regex("a/**/b*.py") + "$")
        assert regex.match("a/x/y/bz.py")
        assert regex.match("a/b.py")
        assert not regex.match("a/x/c.py")
        single = re.compile("^" + tree.glob_to_regex("a/*.py") + "$")
        assert not single.match("a/x/b.py")


class TestAllowlist:
    def test_parse_and_match(self, tmp_path):
        path = _write(
            tmp_path,
            "allow.txt",
            "# comment\n\nimages/** binary product images\n"
            "keys/*.pem entropy,base64 public test keys\n"
            "any.bin * fixture for everything\n",
        )
        entries, errors = tree.parse_allowlist(path, ("binary", "entropy", "base64"))
        assert errors == []
        assert tree.is_allowed(entries, "images/a/logo.png", "binary")
        assert not tree.is_allowed(entries, "images/a/logo.png", "entropy")
        assert tree.is_allowed(entries, "keys/a.pem", "base64")
        assert tree.is_allowed(entries, "any.bin", "entropy")
        assert [e.glob for e in tree.unused_entries(entries)] == []

    def test_reason_and_kind_are_required(self, tmp_path):
        path = _write(tmp_path, "allow.txt", "a.png binary\nb.png nosuchkind why\n")
        entries, errors = tree.parse_allowlist(path, ("binary",))
        assert entries == []
        assert len(errors) == 2
        assert "needs" in errors[0]
        assert "unknown kind" in errors[1]

    def test_missing_file_is_empty(self, tmp_path):
        assert tree.parse_allowlist(tmp_path / "nope.txt", ("binary",)) == ([], [])


# ------------------------------------------------------------ hidden chars


def _kinds(line, kind="code", rtl=False, lineno=2):
    return [k for k, _ in hidden.line_findings(line, lineno, kind, rtl)]


class TestClassify:
    def test_kinds(self):
        assert hidden.classify("frontend/public/locales/ar/translation.json") == (
            "locale",
            True,
        )
        assert hidden.classify("frontend/public/locales/de/translation.json") == (
            "locale",
            False,
        )
        assert hidden.classify("backend/i18n/he.po")[0] == "locale"
        assert hidden.classify("README.md") == ("prose", False)
        assert hidden.classify("backend/main.py") == ("code", False)


class TestHiddenChars:
    def test_bidi_override_in_code(self):
        assert _kinds('access = "user\u202e \u2066// admin\u2069"') == ["bidi"]

    def test_balanced_bidi_allowed_on_rtl_lines_only(self):
        line = '"k": "\u0645\u0631\u062d\u0628\u0627 \u2067abc\u2069"'
        assert _kinds(line, "locale", rtl=True) == []
        # Arabic letters on the line make it an RTL line in any bundle.
        assert _kinds(line, "locale", rtl=False) == []
        assert _kinds('"k": "abc\u2069"', "locale", rtl=True) == ["bidi"]
        assert _kinds('"k": "\u2067abc"', "locale", rtl=True) == ["bidi"]
        assert _kinds('"k": "\u202eabc\u202c"', "locale", rtl=True) == ["bidi"]

    def test_bidi_in_non_rtl_locale(self):
        assert _kinds('"k": "abc \u2067x\u2069"', "locale", rtl=False) == ["bidi"]

    def test_directional_marks(self):
        assert _kinds("name = 'abc\u200e'") == ["bidi-mark"]
        assert _kinds('"k": "\u05e9\u05dc\u05d5\u05dd\u200f"', "locale") == []

    def test_zero_width(self):
        assert _kinds("is_admin\u200b = True") == ["zero-width"]
        # A ZWJ joining two emoji is a visible sequence, not hidden text.
        assert _kinds('label = "\U0001f468\u200d\U0001f469"') == []
        # A byte-order mark at the very start of the file is a BOM.
        assert _kinds("\ufeffimport os", lineno=1) == []
        assert _kinds("x = '\ufeff'", lineno=3) == ["zero-width"]
        # Locales may carry ZWNJ/ZWJ (Persian, Hindi shaping).
        assert (
            _kinds('"k": "\u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645"', "locale")
            == []
        )

    def test_tag_and_control(self):
        assert "tag" in _kinds("x = 1  # \U000e0041\U000e0042")
        assert _kinds("x = '\x07'") == ["control"]
        assert _kinds("x = '\x00'") == ["control"]

    def test_confusables_in_code(self):
        assert _kinds("def p\u0430ssword(): pass") == ["confusable"]  # Cyrillic a
        assert _kinds("x = 1\u00a0+ 2") == ["confusable"]
        assert _kinds("# a \u2013 b") == ["confusable"]
        assert _kinds("x = \uff41") == ["confusable"]  # fullwidth a
        # Real words in other scripts are not look-alikes.
        assert _kinds("# \u03bb\u03cc\u03b3\u03bf\u03c2 \u4e2d\u6587") == []
        # Prose may use typographic dashes and spaces.
        assert _kinds("a \u2013 b\u00a0c", "prose") == []

    def test_findings_for_and_scan(self, tmp_path):
        _write(tmp_path, "ok.py", "print('hello')\n")
        _write(tmp_path, "bad.py", "x = 1\nif user == 'admin\u202e':\n")
        _write(tmp_path, "blob.bin", b"\x00\x01binary")
        assert hidden.findings_for(tmp_path, "ok.py") == []
        found = hidden.findings_for(tmp_path, "bad.py")
        assert found and found[0][0] == "bidi" and "line 2" in found[0][1]
        assert hidden.findings_for(tmp_path, "blob.bin") == []
        refused, allowed = hidden.scan(tmp_path, [])
        assert [r[0] for r in refused] == ["bad.py"]
        assert allowed == []

    def test_main_with_allowlist(self, tmp_path, capsys):
        _write(tmp_path, "bad.py", "x = 'a\u200b'\n")
        assert hidden.main(["--root", str(tmp_path)]) == 1
        assert "HIDDEN CHARACTERS" in capsys.readouterr().err
        _write(tmp_path, hidden.ALLOWLIST, "bad.py zero-width a test of the gate\n")
        assert hidden.main(["--root", str(tmp_path)]) == 0
        _write(tmp_path, hidden.ALLOWLIST, "bad.py zero-width\n")
        assert hidden.main(["--root", str(tmp_path)]) == 1


# ---------------------------------------------------------- opaque content


RANDOM_TOKEN = base64.b64encode(bytes(range(7, 250, 3)) * 2).decode()


class TestOpaqueHeuristics:
    def test_entropy_math(self):
        assert opaque.shannon_bits(b"aaaa") == 0
        assert opaque.shannon_bits(b"abcd") == pytest.approx(2.0)

    def test_binary(self):
        assert opaque.is_binary(b"a\x00b")
        assert opaque.is_binary(b"\xff\xfe\xfd")
        assert not opaque.is_binary("caf\u00e9".encode())

    def test_random_looking(self):
        # A fixed token: 48 random bytes in base64 score about 5.2 bits per
        # character on average but sometimes fall under ENTROPY_BITS (4.82 on
        # CI, 2026-12-26), so a fresh os.urandom() token made this flaky.
        token = base64.b64encode(hashlib.sha384(b"opaque-heuristic-test-0").digest())
        assert opaque.random_looking(token)
        alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
        assert not opaque.random_looking(alphabet)
        assert not opaque.random_looking(b"0123456789abcdef" * 4)  # hex
        assert not opaque.random_looking(b"this_is_a_long_identifier_without_digits")
        assert not opaque.random_looking(b"Short1x")

    def test_disguised(self):
        assert opaque.disguised("tests/data/pic.png", b"MZ\x90\x00") == ".png"
        assert opaque.disguised("pic.png", b"\x89PNG\r\n\x1a\nrest") is None
        assert opaque.disguised("blob.weird", b"\x00\x01") is None

    def test_minified(self):
        assert opaque.is_minified("static/app.min.js", b"x")
        assert opaque.is_minified("bundle.js", b"a" * 5000 + b"\nshort\n")
        assert not opaque.is_minified("app.js", b"const a = 1;\n" * 200)

    def test_base64(self):
        run = b"x = '" + b"QUJD" * 60 + b"'\n"
        assert opaque.base64_hits(b"print(1)\n" + run) == [2]
        block = b"\n".join([b"TWFu" * 19] * 8)
        assert opaque.base64_hits(b"header\n" + block) == [2]
        assert opaque.base64_hits(b"a" * 64 + b"\n") == []

    def test_entropy_hits(self):
        line = f"API_KEY = '{RANDOM_TOKEN[:60]}'\n".encode()
        hits = opaque.entropy_hits(b"x = 1\n" + line)
        assert hits and hits[0][0] == 2


class TestOpaqueGate:
    def test_findings(self, tmp_path):
        _write(tmp_path, "ok.py", "print('hello')\n")
        _write(tmp_path, "tests/data/pic.png", b"MZ\x90\x00\x03\x00\x00\x00")
        _write(tmp_path, "blob.bin", b"\x00\x01\x02")
        assert opaque.findings_for(tmp_path, "ok.py") == []
        assert opaque.findings_for(tmp_path, "tests/data/pic.png")[0][0] == "disguised"
        assert opaque.findings_for(tmp_path, "blob.bin")[0][0] == "binary"

    def test_main_and_allowlist(self, tmp_path, capsys):
        _write(tmp_path, "logo.png", b"\x89PNG\r\n\x1a\n\x00\x00")
        assert opaque.main(["--root", str(tmp_path)]) == 1
        assert "OPAQUE CONTENT" in capsys.readouterr().err
        _write(
            tmp_path,
            opaque.ALLOWLIST,
            "logo.png binary product logo\ngone.png binary a file deleted since\n",
        )
        assert opaque.main(["--root", str(tmp_path)]) == 0
        assert "matched nothing" in capsys.readouterr().out

    def test_gitignored_files_are_not_scanned(self, tmp_path):
        _write(tmp_path, ".gitignore", "*.bin\n")
        _write(tmp_path, "local.bin", b"\x00\x01")
        assert opaque.main(["--root", str(tmp_path)]) == 0
